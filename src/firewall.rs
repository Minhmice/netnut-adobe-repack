use std::path::Path;

#[cfg(windows)]
#[path = "firewall_windows.rs"]
mod native;
#[cfg(windows)]
pub use native::{repair, scan};

const ALL_PROFILES: u8 = 0b111;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Inbound,
    Outbound,
}

pub struct Rule<'a> {
    pub path: &'a Path,
    pub direction: Direction,
    /// Domain = 1, Private = 2, Public = 4.
    pub profiles: u8,
    /// True only for effective, enabled, unrestricted program block rules.
    pub unrestricted: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Gap<'a> {
    pub path: &'a Path,
    pub direction: Direction,
    pub profiles: u8,
}

#[cfg(windows)]
fn same_path(left: &Path, right: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CompareStringOrdinal(
            left: *const u16,
            left_len: i32,
            right: *const u16,
            right_len: i32,
            ignore_case: i32,
        ) -> i32;
    }
    let left: Vec<_> = left.as_os_str().encode_wide().collect();
    let right: Vec<_> = right.as_os_str().encode_wide().collect();
    let (Ok(left_len), Ok(right_len)) = (i32::try_from(left.len()), i32::try_from(right.len()))
    else {
        return false;
    };
    unsafe { CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) == 2 }
}

#[cfg(not(windows))]
fn same_path(left: &Path, right: &Path) -> bool {
    left.as_os_str().eq_ignore_ascii_case(right.as_os_str())
}

pub fn coverage_gaps<'a>(paths: &[&'a Path], rules: &[Rule<'_>]) -> Vec<Gap<'a>> {
    let mut gaps = Vec::new();
    for &path in paths {
        for direction in [Direction::Inbound, Direction::Outbound] {
            let mut missing = ALL_PROFILES;
            for rule in rules {
                if rule.unrestricted && rule.direction == direction && same_path(rule.path, path) {
                    missing &= !rule.profiles;
                    if missing == 0 {
                        break;
                    }
                }
            }
            if missing != 0 {
                gaps.push(Gap {
                    path,
                    direction,
                    profiles: missing,
                });
            }
        }
    }
    gaps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_paths_match_non_ascii_case_without_merging_different_names() {
        assert!(same_path(
            Path::new(r"C:\Apps\Éditeur.exe"),
            Path::new(r"c:\apps\éditeur.exe")
        ));
        assert!(!same_path(
            Path::new(r"C:\Apps\Éditeur.exe"),
            Path::new(r"c:\apps\edit.exe")
        ));
    }

    #[test]
    fn coverage_requires_each_direction_and_profile_for_same_path() {
        let path = Path::new(r"C:\Apps\Editor.exe");
        let other = Path::new(r"C:\Apps\Other.exe");
        let rules = [
            Rule {
                path,
                direction: Direction::Inbound,
                profiles: 1,
                unrestricted: true,
            },
            Rule {
                path,
                direction: Direction::Inbound,
                profiles: 2,
                unrestricted: true,
            },
            Rule {
                path,
                direction: Direction::Inbound,
                profiles: 4,
                unrestricted: false,
            },
            Rule {
                path: other,
                direction: Direction::Outbound,
                profiles: 7,
                unrestricted: true,
            },
        ];
        assert_eq!(
            coverage_gaps(&[path], &rules),
            vec![
                Gap {
                    path,
                    direction: Direction::Inbound,
                    profiles: 4
                },
                Gap {
                    path,
                    direction: Direction::Outbound,
                    profiles: 7
                },
            ]
        );
    }
}
