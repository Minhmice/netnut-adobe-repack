use super::{ALL_PROFILES, Direction, Gap, Rule, coverage_gaps, same_path};
use std::{
    collections::{HashMap, HashSet},
    error::Error,
    ffi::OsString,
    io,
    mem::ManuallyDrop,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};
use windows::{
    Win32::System::{
        Com::*,
        Environment::ExpandEnvironmentStringsW,
        Ole::{SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound},
        Variant::*,
        Wmi::*,
    },
    core::{BSTR, PCWSTR, w},
};

type Result<T, E = Box<dyn Error + Send + Sync>> = std::result::Result<T, E>;

struct Apartment;
impl Apartment {
    fn new() -> Result<Self> {
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok()? };
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}

struct Value(VARIANT);
impl Value {
    fn string(value: BSTR) -> Self {
        let mut variant = VARIANT::default();
        unsafe {
            let data = &mut *variant.Anonymous.Anonymous;
            data.vt = VT_BSTR;
            data.Anonymous.bstrVal = ManuallyDrop::new(value);
        }
        Self(variant)
    }

    fn integer(value: i32) -> Self {
        let mut variant = VARIANT::default();
        unsafe {
            let data = &mut *variant.Anonymous.Anonymous;
            data.vt = VT_I4;
            data.Anonymous.lVal = value;
        }
        Self(variant)
    }

    fn get(row: &IWbemClassObject, name: &str) -> Result<Self> {
        let mut value = Self(VARIANT::default());
        let name: Vec<_> = name.encode_utf16().chain(Some(0)).collect();
        unsafe { row.Get(PCWSTR(name.as_ptr()), 0, &mut value.0, None, None)? };
        Ok(value)
    }

    fn number(&self) -> Result<Option<i32>> {
        unsafe {
            let data = &*self.0.Anonymous.Anonymous;
            match data.vt {
                VT_NULL | VT_EMPTY => Ok(None),
                VT_I4 => Ok(Some(data.Anonymous.lVal)),
                VT_I2 => Ok(Some(data.Anonymous.iVal.into())),
                VT_UI2 => Ok(Some(data.Anonymous.uiVal.into())),
                VT_UI4 => Ok(Some(data.Anonymous.ulVal as i32)),
                VT_BOOL => Ok(Some(i32::from(data.Anonymous.boolVal.as_bool()))),
                _ => Err(io::Error::other("Unexpected firewall property type").into()),
            }
        }
    }

    fn text(&self) -> Result<Option<String>> {
        unsafe {
            let data = &*self.0.Anonymous.Anonymous;
            match data.vt {
                VT_NULL | VT_EMPTY => Ok(None),
                VT_BSTR => Ok(Some(String::try_from(&*data.Anonymous.bstrVal)?)),
                _ => Err(io::Error::other("Unexpected firewall string type").into()),
            }
        }
    }

    fn array(&self) -> Result<Option<(u16, *mut SAFEARRAY, i32, i32)>> {
        unsafe {
            let data = &*self.0.Anonymous.Anonymous;
            if matches!(data.vt, VT_NULL | VT_EMPTY) {
                return Ok(None);
            }
            if data.vt.0 & VT_ARRAY.0 == 0 {
                return Err(io::Error::other("Expected firewall array").into());
            }
            let array = data.Anonymous.parray;
            if array.is_null() {
                return Err(io::Error::other("Missing firewall array").into());
            }
            Ok(Some((
                data.vt.0 & !VT_ARRAY.0,
                array,
                SafeArrayGetLBound(array, 1)?,
                SafeArrayGetUBound(array, 1)?,
            )))
        }
    }

    // The NetSecurity provider represents an unrestricted array by NULL or an
    // empty array. A literal Any or * also denotes an unrestricted value.
    fn any_array(&self) -> Result<bool> {
        let Some((kind, array, low, high)) = self.array()? else {
            return Ok(true);
        };
        if kind != VT_BSTR.0 {
            return Err(io::Error::other("Unexpected firewall string array type").into());
        }
        if high < low {
            return Ok(true);
        }
        if high != low {
            return Ok(false);
        }
        let mut item = BSTR::new();
        unsafe { SafeArrayGetElement(array, &low, &mut item as *mut _ as *mut _)? };
        let text = String::try_from(&item)?;
        Ok(text.eq_ignore_ascii_case("any") || text == "*")
    }

    fn empty_array(&self) -> Result<bool> {
        match self.array()? {
            None => Ok(true),
            Some((kind, _, low, high)) if kind == VT_BSTR.0 => Ok(high < low),
            _ => Err(io::Error::other("Unexpected firewall string array type").into()),
        }
    }

    fn enforcement(&self) -> Result<bool> {
        let Some((kind, array, low, high)) = self.array()? else {
            return Ok(false);
        };
        if high < low {
            return Ok(false);
        }
        for index in low..=high {
            let code = match kind {
                n if n == VT_I4.0 => {
                    let mut value = 0i32;
                    unsafe { SafeArrayGetElement(array, &index, &mut value as *mut _ as *mut _)? };
                    value
                }
                n if n == VT_I2.0 || n == VT_UI2.0 => {
                    let mut value = 0u16;
                    unsafe { SafeArrayGetElement(array, &index, &mut value as *mut _ as *mut _)? };
                    i32::from(value)
                }
                _ => return Err(io::Error::other("Unexpected enforcement status type").into()),
            };
            if !acceptable_status(code) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
impl Drop for Value {
    fn drop(&mut self) {
        let _ = unsafe { VariantClear(&mut self.0) };
    }
}

// Enforced and ProfileInactive are the only positive ActiveStore states.
// NotApplicable is not evidence that a rule was deployed.
fn acceptable_status(code: i32) -> bool {
    matches!(code, 1 | 5)
}

fn unrestricted_text(value: Option<String>) -> bool {
    value.is_none_or(|s| s.is_empty() || s == "*" || s.eq_ignore_ascii_case("any"))
}

fn number(row: &IWbemClassObject, name: &str) -> Result<Option<i32>> {
    Value::get(row, name)?.number()
}
fn text(row: &IWbemClassObject, name: &str) -> Result<Option<String>> {
    Value::get(row, name)?.text()
}
fn any_array(row: &IWbemClassObject, name: &str) -> Result<bool> {
    Value::get(row, name)?.any_array()
}
fn empty_array(row: &IWbemClassObject, name: &str) -> Result<bool> {
    Value::get(row, name)?.empty_array()
}
fn no_text(row: &IWbemClassObject, name: &str) -> Result<bool> {
    Ok(unrestricted_text(text(row, name)?))
}
fn no_identity(row: &IWbemClassObject, name: &str) -> Result<bool> {
    Ok(text(row, name)?.is_none_or(|value| value.is_empty()))
}
fn not_negated(row: &IWbemClassObject) -> Result<bool> {
    Ok(matches!(number(row, "IsNegated")?, None | Some(0)))
}

struct Provider {
    services: IWbemServices,
}
impl Provider {
    fn connect() -> Result<Self> {
        unsafe {
            let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)?;
            let empty = BSTR::new();
            let services = locator.ConnectServer(
                &BSTR::from(r"ROOT\StandardCimv2"),
                &empty,
                &empty,
                &empty,
                0,
                &empty,
                None,
            )?;
            // RPC_C_AUTHN_DEFAULT and RPC_C_AUTHZ_DEFAULT; request impersonation
            // for the local firewall provider without changing process security.
            CoSetProxyBlanket(
                &services,
                u32::MAX,
                u32::MAX,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )?;
            Ok(Self { services })
        }
    }

    fn context(store: &str) -> Result<IWbemContext> {
        unsafe {
            let context: IWbemContext = CoCreateInstance(&WbemContext, None, CLSCTX_INPROC_SERVER)?;
            let value = Value::string(BSTR::from(store));
            context.SetValue(w!("PolicyStore"), 0, &value.0)?;
            Ok(context)
        }
    }

    fn enumerate(
        &self,
        class: &str,
        mut visit: impl FnMut(&IWbemClassObject) -> Result<()>,
    ) -> Result<()> {
        unsafe {
            let context = Self::context("ActiveStore")?;
            let rows = self.services.CreateInstanceEnum(
                &BSTR::from(class),
                WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_FORWARD_ONLY.0 | WBEM_FLAG_RETURN_IMMEDIATELY.0),
                &context,
            )?;
            self.visit_rows(rows, &mut visit)
        }
    }

    fn related(
        &self,
        rule_path: &str,
        class: &str,
        mut visit: impl FnMut(&IWbemClassObject) -> Result<()>,
    ) -> Result<()> {
        unsafe {
            let context = Self::context("ActiveStore")?;
            let query = format!("ASSOCIATORS OF {{{rule_path}}} WHERE ResultClass = {class}");
            let rows = self.services.ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(query),
                WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_FORWARD_ONLY.0 | WBEM_FLAG_RETURN_IMMEDIATELY.0),
                &context,
            )?;
            self.visit_rows(rows, &mut visit)
        }
    }

    fn visit_rows(
        &self,
        rows: IEnumWbemClassObject,
        visit: &mut impl FnMut(&IWbemClassObject) -> Result<()>,
    ) -> Result<()> {
        unsafe {
            CoSetProxyBlanket(
                &rows,
                u32::MAX,
                u32::MAX,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )?;
            loop {
                let mut row = [None];
                let mut count = 0;
                rows.Next(WBEM_INFINITE, &mut row, &mut count).ok()?;
                if count == 0 {
                    break;
                }
                visit(
                    row[0]
                        .as_ref()
                        .ok_or_else(|| io::Error::other("Missing WMI result"))?,
                )?;
            }
        }
        Ok(())
    }

    fn profiles(&self) -> Result<()> {
        let mut seen = 0u8;
        self.enumerate("MSFT_NetFirewallProfile", |row| {
            let profile = match text(row, "Name")?.as_deref() {
                Some("Domain") => 1,
                Some("Private") => 2,
                Some("Public") => 4,
                _ => return Ok(()),
            };
            if seen & profile != 0 {
                return Err(io::Error::other("Duplicate active firewall profile").into());
            }
            if number(row, "Enabled")? != Some(1) {
                return Err(
                    io::Error::other("An active firewall profile is disabled or unknown").into(),
                );
            }
            if number(row, "AllowLocalFirewallRules")? != Some(1) {
                return Err(io::Error::other(
                    "An active firewall profile does not allow local rules",
                )
                .into());
            }
            if !any_array(row, "DisabledInterfaceAliases")? {
                return Err(io::Error::other("A firewall profile excludes interfaces").into());
            }
            seen |= profile;
            Ok(())
        })?;
        if seen != ALL_PROFILES {
            return Err(io::Error::other("Missing active firewall profile").into());
        }
        Ok(())
    }

    fn prepare(&self, spec: &RuleSpec) -> Result<(IWbemClassObject, IWbemContext)> {
        unsafe {
            let context = Self::context("PersistentStore")?;
            let program = Value::string(path_bstr(spec.path));
            context.SetValue(w!("Program"), 0, &program.0)?;
            let protocol = Value::string(BSTR::from("Any"));
            context.SetValue(w!("Protocol"), 0, &protocol.0)?;
            let mut class = None;
            self.services.GetObject(
                &BSTR::from("MSFT_NetFirewallRule"),
                WBEM_GENERIC_FLAG_TYPE(0),
                None,
                Some(&mut class),
                None,
            )?;
            let rule = class
                .ok_or_else(|| io::Error::other("Missing firewall rule class"))?
                .SpawnInstance(0)?;
            for (name, value) in [
                (w!("InstanceID"), Value::string(BSTR::from(&spec.name))),
                (w!("ElementName"), Value::string(BSTR::from(&spec.display))),
                (
                    w!("RuleGroup"),
                    Value::string(BSTR::from("Adobe Offline Installer")),
                ),
                (w!("Enabled"), Value::integer(1)),
                (w!("Action"), Value::integer(4)),
                (
                    w!("Direction"),
                    Value::integer(match spec.direction {
                        Direction::Inbound => 1,
                        Direction::Outbound => 2,
                    }),
                ),
                (w!("Profiles"), Value::integer(i32::from(spec.profiles))),
            ] {
                rule.Put(name, 0, &value.0, 0)?;
            }
            Ok((rule, context))
        }
    }

    fn create(&self, spec: &RuleSpec) -> Result<()> {
        let (rule, context) = self.prepare(spec)?;
        // Unlike INetFwRules::Add, CREATE_ONLY must not overwrite an
        // existing rule when a deterministic identifier collides.
        unsafe {
            self.services.PutInstance(
                &rule,
                WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_CREATE_ONLY.0),
                &context,
                None,
            )?;
        }
        Ok(())
    }
}

fn path_bstr(path: &Path) -> BSTR {
    BSTR::from_wide(&path.as_os_str().encode_wide().collect::<Vec<_>>())
}

fn expand_path(path: &str) -> Result<PathBuf> {
    if !path.contains('%') {
        return Ok(PathBuf::from(path));
    }
    let input: Vec<_> = path.encode_utf16().chain(Some(0)).collect();
    let len = unsafe { ExpandEnvironmentStringsW(PCWSTR(input.as_ptr()), None) };
    if len == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut output = vec![0u16; len as usize];
    let written = unsafe { ExpandEnvironmentStringsW(PCWSTR(input.as_ptr()), Some(&mut output)) };
    if written == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if written > len {
        return Err(io::Error::other("Environment changed during firewall scan").into());
    }
    output.truncate(written as usize - 1);
    Ok(PathBuf::from(OsString::from_wide(&output)))
}

fn key(row: &IWbemClassObject) -> Result<(String, String)> {
    let class = text(row, "CreationClassName")?
        .ok_or_else(|| io::Error::other("Missing firewall rule identity"))?;
    let id = text(row, "InstanceID")?
        .ok_or_else(|| io::Error::other("Missing firewall rule identity"))?;
    Ok((class.to_ascii_lowercase(), id.to_ascii_lowercase()))
}

struct Candidate {
    path: PathBuf,
    rule_path: Option<String>,
    filters: u8,
    valid: bool,
    direction: Option<Direction>,
    profiles: u8,
}

fn scan_with<'a>(provider: &Provider, paths: &[&'a Path]) -> Result<Vec<Gap<'a>>> {
    provider.profiles()?;
    let mut candidates: HashMap<(String, String), Candidate> = HashMap::new();
    provider.enumerate("MSFT_NetApplicationFilter", |row| {
        let Some(program) = text(row, "AppPath")? else {
            return Ok(());
        };
        let path = expand_path(&program)?;
        if !path.is_absolute() || !paths.iter().any(|p| same_path(p, &path)) {
            return Ok(());
        }
        let candidate = Candidate {
            path,
            rule_path: None,
            filters: 1,
            valid: no_text(row, "Package")? && not_negated(row)?,
            direction: None,
            profiles: 0,
        };
        if candidates.insert(key(row)?, candidate).is_some() {
            return Err(io::Error::other("Duplicate firewall application filter").into());
        }
        Ok(())
    })?;
    if candidates.is_empty() {
        return Ok(coverage_gaps(paths, &[]));
    }

    let mut bypass_rules = HashSet::new();
    provider.enumerate("MSFT_NetFirewallRule", |row| {
        let identity = key(row)?;
        let enabled = number(row, "Enabled")?;
        let action = number(row, "Action")?;
        match (enabled, action) {
            (Some(1), Some(2)) => {
                bypass_rules.insert(identity.clone());
            }
            (Some(1), Some(4)) | (Some(2), _) => {}
            _ => return Err(io::Error::other("Unknown active firewall rule state").into()),
        }
        let Some(candidate) = candidates.get_mut(&identity) else {
            return Ok(());
        };
        if candidate.filters & 2 != 0 {
            return Err(io::Error::other("Duplicate active firewall rule").into());
        }
        candidate.filters |= 2;
        let direction = match number(row, "Direction")? {
            Some(1) => Some(Direction::Inbound),
            Some(2) => Some(Direction::Outbound),
            _ => None,
        };
        let profiles = match number(row, "Profiles")? {
            Some(0) => ALL_PROFILES,
            Some(n @ 1..=7) => n as u8,
            _ => 0,
        };
        candidate.valid &= enabled == Some(1)
            && action == Some(4)
            && Value::get(row, "EnforcementStatus")?.enforcement()?
            && no_identity(row, "Owner")?
            && no_identity(row, "PackageFamilyName")?
            && no_identity(row, "PolicyAppId")?
            && empty_array(row, "Platforms")?
            && empty_array(row, "RemoteDynamicKeywordAddresses")?;
        candidate.direction = direction;
        candidate.profiles = profiles;
        candidate.rule_path = text(row, "__RELPATH")?;
        Ok(())
    })?;

    // Security and service filters are safely enumerable on standard accounts;
    // address, port and interface classes may return access denied mid-stream.
    // An authenticated allow-bypass rule may override any block rule.
    provider.enumerate("MSFT_NetNetworkLayerSecurityFilter", |row| {
        let identity = key(row)?;
        if bypass_rules.remove(&identity) && number(row, "OverrideBlockRules")? != Some(0) {
            return Err(
                io::Error::other("An active allow rule may override firewall blocks").into(),
            );
        }
        if let Some(candidate) = candidates.get_mut(&identity) {
            if candidate.filters & 128 != 0 {
                return Err(io::Error::other("Duplicate firewall security filter").into());
            }
            candidate.filters |= 128;
            candidate.valid &= not_negated(row)?
                && number(row, "Authentication")? == Some(0)
                && number(row, "Encryption")? == Some(0)
                && number(row, "OverrideBlockRules")? == Some(0)
                && no_text(row, "LocalUsers")?
                && no_text(row, "RemoteUsers")?
                && no_text(row, "RemoteMachines")?;
        }
        Ok(())
    })?;
    if !bypass_rules.is_empty() {
        return Err(io::Error::other("Missing allow rule security filter").into());
    }
    provider.enumerate("MSFT_NetServiceFilter", |row| {
        if let Some(candidate) = candidates.get_mut(&key(row)?) {
            if candidate.filters & 16 != 0 {
                return Err(io::Error::other("Duplicate firewall service filter").into());
            }
            candidate.filters |= 16;
            candidate.valid &= not_negated(row)? && no_text(row, "ServiceName")?;
        }
        Ok(())
    })?;

    for (identity, candidate) in &mut candidates {
        let Some(rule_path) = candidate.rule_path.as_deref() else {
            continue;
        };
        if !candidate.valid || candidate.direction.is_none() || candidate.profiles == 0 {
            continue;
        }
        for (class, bit) in [
            ("MSFT_NetAddressFilter", 4),
            ("MSFT_NetProtocolPortFilter", 8),
            ("MSFT_NetInterfaceFilter", 32),
            ("MSFT_NetInterfaceTypeFilter", 64),
        ] {
            provider.related(rule_path, class, |row| {
                if &key(row)? != identity {
                    return Err(io::Error::other("Firewall association identity mismatch").into());
                }
                if candidate.filters & bit != 0 {
                    return Err(io::Error::other("Duplicate firewall restriction filter").into());
                }
                candidate.filters |= bit;
                candidate.valid &= not_negated(row)?
                    && match class {
                        "MSFT_NetAddressFilter" => {
                            any_array(row, "LocalAddress")? && any_array(row, "RemoteAddress")?
                        }
                        "MSFT_NetProtocolPortFilter" => {
                            text(row, "Protocol")?.is_some_and(|p| p.eq_ignore_ascii_case("any"))
                                && any_array(row, "LocalPort")?
                                && any_array(row, "RemotePort")?
                                && any_array(row, "IcmpType")?
                                && number(row, "DynamicTransport")? == Some(0)
                        }
                        "MSFT_NetInterfaceFilter" => any_array(row, "InterfaceAlias")?,
                        "MSFT_NetInterfaceTypeFilter" => number(row, "InterfaceType")? == Some(0),
                        _ => false,
                    };
                Ok(())
            })?;
            if !candidate.valid || candidate.filters & bit == 0 {
                break;
            }
        }
    }
    let rules: Vec<_> = candidates
        .values()
        .filter_map(|candidate| {
            Some(Rule {
                path: &candidate.path,
                direction: candidate.direction?,
                profiles: candidate.profiles,
                unrestricted: candidate.valid && candidate.filters == u8::MAX,
            })
        })
        .collect();
    Ok(coverage_gaps(paths, &rules))
}

/// Reads ActiveStore policy and deployment statuses. This is not a WFP
/// packet-level attestation; third-party filters or callouts, unknown policy
/// changes during the scan, and later policy changes may affect traffic.
/// A system-wide allow-bypass rule causes an error, even if unrelated.
pub fn scan<'a>(paths: &[&'a Path]) -> Result<Vec<Gap<'a>>> {
    let _apartment = Apartment::new().map_err(portable_error)?;
    (|| {
        let provider = Provider::connect()?;
        scan_with(&provider, paths)
    })()
    .map_err(portable_error)
}

// Windows errors can contain apartment-bound COM error information. Copy the
// message while COM is still initialized, before returning it across threads.
fn portable_error(error: Box<dyn Error + Send + Sync>) -> Box<dyn Error + Send + Sync> {
    io::Error::other(error.to_string()).into()
}

struct RuleSpec<'a> {
    path: &'a Path,
    direction: Direction,
    profiles: u8,
    name: String,
    display: String,
}
impl<'a> RuleSpec<'a> {
    fn from_gap(gap: &Gap<'a>) -> Result<Self> {
        let path = gap
            .path
            .to_str()
            .ok_or_else(|| io::Error::other("Firewall path is not valid Unicode"))?;
        let direction = match gap.direction {
            Direction::Inbound => "Inbound",
            Direction::Outbound => "Outbound",
        };
        let profiles = [(1, "Domain"), (2, "Private"), (4, "Public")]
            .into_iter()
            .filter_map(|(bit, name)| (gap.profiles & bit != 0).then_some(name))
            .collect::<Vec<_>>()
            .join(",");
        if profiles.is_empty() || gap.profiles & !ALL_PROFILES != 0 {
            return Err(io::Error::other("Invalid firewall profile mask").into());
        }
        let material = format!("{}|{}|{}", path.to_lowercase(), direction, profiles);
        let digest = ring::digest::digest(&ring::digest::SHA256, material.as_bytes());
        let hash = digest
            .as_ref()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>();
        let filename = gap
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| io::Error::other("Invalid firewall file name"))?;
        Ok(Self {
            path: gap.path,
            direction: gap.direction,
            profiles: gap.profiles,
            name: format!("AdobeOffline-{hash}"),
            display: format!("Adobe Offline {direction}: {filename}"),
        })
    }
}

/// Adds only missing profile/direction coverage to PersistentStore, then
/// returns any gaps still visible in ActiveStore. Requires elevation to write.
pub fn repair<'a>(paths: &[&'a Path]) -> Result<Vec<Gap<'a>>> {
    let _apartment = Apartment::new().map_err(portable_error)?;
    (|| {
        let provider = Provider::connect()?;
        let gaps = scan_with(&provider, paths)?;
        let mut created = HashSet::new();
        for gap in &gaps {
            let spec = RuleSpec::from_gap(gap)?;
            if created.insert(spec.name.clone()) {
                provider.create(&spec)?;
            }
        }
        scan_with(&provider, paths)
    })()
    .map_err(portable_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "reads the local Windows firewall policy"]
    fn active_store_scan_is_read_only() {
        let paths = if let Some(file) = std::env::var_os("RELAY_FIREWALL_PATHS") {
            std::fs::read_to_string(file)
                .unwrap()
                .trim_start_matches('\u{feff}')
                .lines()
                .map(PathBuf::from)
                .collect::<Vec<_>>()
        } else {
            let program_files = std::env::var_os("ProgramFiles").unwrap();
            vec![PathBuf::from(program_files).join(
                r"Adobe\Adobe Illustrator 2027\Support Files\Contents\Windows\Illustrator.exe",
            )]
        };
        let refs: Vec<_> = paths.iter().map(PathBuf::as_path).collect();
        let gaps = scan(&refs).unwrap();
        eprintln!(
            "{} paths, {} firewall gaps: {gaps:?}",
            refs.len(),
            gaps.len()
        );
    }

    #[test]
    fn prepared_rule_has_exact_create_fields_without_writing() {
        let _apartment = Apartment::new().unwrap();
        let provider = Provider::connect().unwrap();
        let gap = Gap {
            path: Path::new(r"C:\Adobe\Editor.exe"),
            direction: Direction::Outbound,
            profiles: 5,
        };
        let spec = RuleSpec::from_gap(&gap).unwrap();
        let (rule, context) = provider.prepare(&spec).unwrap();
        assert_eq!(
            text(&rule, "InstanceID").unwrap().as_deref(),
            Some(spec.name.as_str())
        );
        assert_eq!(
            text(&rule, "ElementName").unwrap().as_deref(),
            Some("Adobe Offline Outbound: Editor.exe")
        );
        assert_eq!(
            text(&rule, "RuleGroup").unwrap().as_deref(),
            Some("Adobe Offline Installer")
        );
        assert_eq!(number(&rule, "Enabled").unwrap(), Some(1));
        assert_eq!(number(&rule, "Action").unwrap(), Some(4));
        assert_eq!(number(&rule, "Direction").unwrap(), Some(2));
        assert_eq!(number(&rule, "Profiles").unwrap(), Some(5));
        unsafe {
            let store = Value(context.GetValue(w!("PolicyStore"), 0).unwrap());
            let program = Value(context.GetValue(w!("Program"), 0).unwrap());
            let protocol = Value(context.GetValue(w!("Protocol"), 0).unwrap());
            assert_eq!(store.text().unwrap().as_deref(), Some("PersistentStore"));
            assert_eq!(
                program.text().unwrap().as_deref(),
                Some(r"C:\Adobe\Editor.exe")
            );
            assert_eq!(protocol.text().unwrap().as_deref(), Some("Any"));
        }
    }

    #[test]
    fn deployment_status_rejects_all_explicit_failures() {
        use windows::Win32::System::Ole::{SafeArrayCreateVector, SafeArrayPutElement};
        fn statuses(codes: &[i32]) -> Value {
            unsafe {
                let array = SafeArrayCreateVector(VT_I4, 0, codes.len() as u32);
                assert!(!array.is_null());
                let mut value = Value(VARIANT::default());
                let data = &mut *value.0.Anonymous.Anonymous;
                data.vt = VARENUM(VT_ARRAY.0 | VT_I4.0);
                data.Anonymous.parray = array;
                for (index, code) in codes.iter().enumerate() {
                    SafeArrayPutElement(array, &(index as i32), code as *const _ as *const _)
                        .unwrap();
                }
                value
            }
        }
        assert!(statuses(&[5, 1, 1, 1]).enforcement().unwrap());
        assert!(!statuses(&[1, 16, 1]).enforcement().unwrap());
        assert!(!statuses(&[]).enforcement().unwrap());
        assert!(!statuses(&[0]).enforcement().unwrap());
        assert!([1, 5].into_iter().all(acceptable_status));
        assert!(
            (0..=25)
                .filter(|v| *v != 1 && *v != 5)
                .all(|v| !acceptable_status(v))
        );
    }

    #[test]
    fn generated_rule_identifies_exact_missing_coverage() {
        let path = Path::new(r"C:\Adobe\Editor.exe");
        let gap = Gap {
            path,
            direction: Direction::Outbound,
            profiles: 5,
        };
        let first = RuleSpec::from_gap(&gap).unwrap();
        let second = RuleSpec::from_gap(&gap).unwrap();
        assert_eq!(first.name, second.name);
        assert_eq!(
            first.name,
            "AdobeOffline-53CEE518E99DA2A76967C15A7F1302476827A7A990202E743A4566761559CFE6"
        );
        assert_eq!(first.display, "Adobe Offline Outbound: Editor.exe");
        assert_eq!(first.profiles, 5);
        assert_ne!(
            first.name,
            RuleSpec::from_gap(&Gap {
                path,
                direction: Direction::Inbound,
                profiles: 5
            })
            .unwrap()
            .name
        );
        assert_ne!(
            first.name,
            RuleSpec::from_gap(&Gap {
                path,
                direction: Direction::Outbound,
                profiles: 7
            })
            .unwrap()
            .name
        );
        assert!(
            RuleSpec::from_gap(&Gap {
                path,
                direction: Direction::Inbound,
                profiles: 0
            })
            .is_err()
        );
    }
}
