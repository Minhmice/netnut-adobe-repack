![NETNUT — Adobe Offline Manager, vòng dither xanh lime](media/netnut.gif)

# netnut-adobe-repack

![Windows x64](https://img.shields.io/badge/Windows-x64-C4F26C?style=flat-square&labelColor=191A1D) ![Rust 2024](https://img.shields.io/badge/Rust-2024-C4F26C?style=flat-square&labelColor=191A1D) ![Slint](https://img.shields.io/badge/Slint-1.14.1-C4F26C?style=flat-square&labelColor=191A1D)

**Ứng dụng nào đã được chặn cả hai chiều?** NETNUT rà từng tệp thực thi của Photoshop, Illustrator, Premiere Pro và After Effects trên Windows. Mở **Helper** để xem riêng kết nối vào và ra của từng tiến trình phụ.

**[Tải NETNUT cho Windows x64 (.exe)](https://github.com/Minhmice/netnut-adobe-repack/releases/latest/download/netnut-adobe-repack.exe)**

**Mật khẩu mở ứng dụng:** `minh2908`

[Biên dịch](#biên-dịch) · [Cách dùng](#cách-dùng) · [Phạm vi bảo vệ](#phạm-vi-bảo-vệ)

![Bảng điều khiển NETNUT với hàng đợi và trạng thái bốn ứng dụng](media/dashboard.png)

## Biên dịch

Dùng Windows x64, Rust stable hỗ trợ edition 2024, Visual Studio Build Tools với **Desktop development with C++** và Windows SDK. Chạy trong PowerShell:

```powershell
git clone https://github.com/Minhmice/netnut-adobe-repack.git
cd netnut-adobe-repack
cargo build --locked --release --bin netnut-adobe-repack
.\target\release\netnut-adobe-repack.exe
```

## Cách dùng

1. Chạy `netnut-adobe-repack.exe`, nhập mật khẩu ở trên và chọn **Mở khóa**.
2. **Quét lại** để đọc trạng thái hiện tại. Nếu cài khác đường dẫn mặc định, dùng **Thư mục** trên dòng ứng dụng tương ứng.
3. Chọn ứng dụng. **Tải và cài đặt** chỉ tải những bản còn thiếu; **Kiểm tra và áp rule** dành cho các bản đã cài. Kiểm tra từng đường dẫn rồi chọn **Xác nhận và chạy** hoặc **Hủy**. Nếu trình cài yêu cầu thao tác, hoàn tất rồi xác nhận kết quả trong NETNUT.

   NETNUT tìm WinRAR trong Program Files rồi tra Registry của máy. Nếu không tìm thấy, chọn **Thư mục WinRAR** trong màn xác nhận và trỏ đến thư mục tin cậy chứa `Rar.exe`. Khi thử lại, NETNUT kiểm tra tệp đã tải đủ trước khi kết nối Drive và tải lại nếu nội dung sai.

4. **Helper** hiển thị hai chiều kết nối. **Logs** ghi kết quả quét và lỗi tải. Nếu tải thất bại, kiểm tra kết nối và quyền truy cập Drive trước khi thử lại.
5. Windows có thể yêu cầu quyền quản trị khi bổ sung rule. Quét lại sau khi cập nhật hoặc di chuyển ứng dụng.

> [!WARNING]
> Quy tắc chặn có thể ảnh hưởng cả mạng LAN, đồng bộ, cập nhật và ứng dụng khác dùng chung helper. Để xem hoặc tắt một quy tắc, mở `wf.msc`, tìm đúng đường dẫn trong **Inbound Rules** và **Outbound Rules** rồi chọn **Disable Rule** cho từng chiều cần khôi phục.

## Phạm vi bảo vệ

- **EXE có sẵn bốn nguồn Drive, không chứa bộ cài.** Không cần tệp danh mục rời. Các ID Drive công khai. NETNUT kiểm tra chữ ký danh mục, dung lượng và SHA-256 của từng tệp. Việc khớp mã băm không chứng minh đây là bộ cài chính thức hay an toàn. Chỉ tiếp tục nếu bạn tin nguồn và có quyền sử dụng.
- **Kết quả quét có phạm vi.** Trạng thái đủ quy tắc chỉ áp dụng cho những tệp NETNUT nhận diện tại thời điểm quét, không phải bằng chứng mọi lưu lượng đều bị chặn.

<details>
<summary><strong>Góc kỹ thuật · chuyển động dither và kiểm thử</strong></summary>

Vòng sáng bên trái được vẽ trên lưới 192 × 192. Mỗi điểm ảnh so sánh cường độ sóng với ngưỡng Bayer 4 × 4. Khi quét xong, cùng lưới đó chuyển thành dấu xác nhận. Xem [bộ vẽ](src/artwork.rs) và [giao diện Slint](src/ui.slint).

```powershell
cargo fmt --check
cargo test --locked --release --lib --bin netnut-adobe-repack --test inventory
```

</details>

---

Dự án độc lập, không liên kết với Adobe. Chỉ sử dụng với phần mềm bạn có quyền sử dụng.
