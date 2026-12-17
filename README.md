![NETNUT — Adobe Offline Manager, vòng dither xanh lime](media/netnut.gif)

# netnut-adobe-repack

![Windows x64](https://img.shields.io/badge/Windows-x64-C4F26C?style=flat-square&labelColor=191A1D) ![Rust 2024](https://img.shields.io/badge/Rust-2024-C4F26C?style=flat-square&labelColor=191A1D) ![Slint](https://img.shields.io/badge/Slint-1.14.1-C4F26C?style=flat-square&labelColor=191A1D)

**Ứng dụng nào đã được chặn cả hai chiều?** NETNUT rà từng tệp thực thi của Photoshop, Illustrator, Premiere Pro và After Effects trên Windows. Mở **Helper** để xem riêng kết nối vào và ra của từng tiến trình phụ.

[Biên dịch](#biên-dịch) · [Lần chạy đầu](#lần-chạy-đầu) · [Phạm vi bảo vệ](#phạm-vi-bảo-vệ)

![Bảng điều khiển NETNUT với hàng đợi và trạng thái bốn ứng dụng](media/dashboard.png)

## Biên dịch

Dùng Windows x64, Rust stable hỗ trợ edition 2024, Visual Studio Build Tools với **Desktop development with C++** và Windows SDK. Chạy trong PowerShell:

```powershell
git clone https://github.com/Minhmice/netnut-adobe-repack.git
cd netnut-adobe-repack
cargo build --locked --release --bin netnut-adobe-repack
.\target\release\netnut-adobe-repack.exe
```

## Lần chạy đầu

1. **Tạo mật khẩu** riêng, tối thiểu 8 ký tự. Những lần sau dùng mật khẩu này để mở khóa.
2. **Quét lại** để đọc trạng thái hiện tại. Nếu cài khác đường dẫn mặc định, dùng **Thư mục** trên dòng ứng dụng tương ứng.
3. **Helper** hiển thị đường dẫn và hai cột `INBOUND` / `OUTBOUND`. **Logs** ghi kết quả quét. Chỉ xem hai mục này không yêu cầu áp quy tắc mới.
4. Muốn thay đổi tường lửa, kiểm tra phạm vi trong hộp xác nhận trước khi cấp quyền quản trị. Quét lại sau khi cập nhật hoặc di chuyển ứng dụng.

> [!WARNING]
> Quy tắc chặn có thể ảnh hưởng cả mạng LAN, đồng bộ, cập nhật và ứng dụng khác dùng chung helper. Để xem hoặc tắt một quy tắc, mở `wf.msc`, tìm đúng đường dẫn trong **Inbound Rules** và **Outbound Rules** rồi chọn **Disable Rule** cho từng chiều cần khôi phục.

## Phạm vi bảo vệ

- **Không kèm bộ cài Adobe, liên kết tải hay danh mục riêng.** Không có `RELAY.catalog` hợp lệ, bạn vẫn có thể rà và bổ sung quy tắc cho ứng dụng đã cài. Tính năng tải cần danh mục có chữ ký hợp lệ và kiểm tra kích thước, SHA-256 của tệp.
- **Mật khẩu chỉ khóa giao diện.** NETNUT lưu salt và kết quả PBKDF2-HMAC-SHA256 tại `%LOCALAPPDATA%\netnut-adobe-repack.lock`. Người có quyền sửa tệp này có thể đặt lại khóa. Đây không phải cơ chế phân quyền Windows.
- **Kết quả quét có phạm vi.** Trạng thái đủ quy tắc chỉ áp dụng cho những tệp NETNUT nhận diện tại thời điểm quét, không phải bằng chứng mọi lưu lượng đều bị chặn.

<details>
<summary><strong>Góc kỹ thuật · chuyển động dither và kiểm thử</strong></summary>

Vòng sáng bên trái được vẽ trên lưới 192 × 192. Mỗi điểm ảnh so sánh cường độ sóng với ngưỡng Bayer 4 × 4. Khi quét xong, cùng lưới đó chuyển thành dấu xác nhận. Xem [bộ vẽ](src/artwork.rs) và [giao diện Slint](src/ui.slint).

```powershell
cargo fmt --check
cargo test --locked --release --lib --test inventory
```

</details>

---

Dự án độc lập, không liên kết với Adobe. Chỉ sử dụng với phần mềm bạn có quyền sử dụng.
