# LIQI Key API + Web quản lý key

Đây là bộ API và trang quản trị độc lập. Trang web quản lý key và API dùng chung một máy chủ, vì vậy không cần cấu hình CORS giữa hai phần.

## Chạy trên Windows 10

1. Cài Node.js bản LTS từ https://nodejs.org/
2. Giải nén ZIP.
3. Mở thư mục `LIQI_Key_API`, nhấn vào thanh địa chỉ File Explorer, gõ `cmd` rồi Enter.
4. Chạy:
   ```bat
   npm install
   ```
5. Tạo file `.env` bằng cách sao chép `.env.example`, sau đó sửa `ADMIN_USERNAME`, `ADMIN_PASSWORD` và `SESSION_SECRET`.
6. Chạy:
   ```bat
   npm start
   ```
7. Mở trình duyệt tại `http://localhost:3000`.

## API cho ứng dụng của bạn

`POST /api/license/activate`

JSON:
```json
{
  "key": "LIQI-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX",
  "deviceId": "device-id-generated-by-your-own-app"
}
```

Thành công:
```json
{
  "valid": true,
  "message": "Kích hoạt thành công.",
  "expiresAt": "ISO-8601 hoặc null",
  "deviceId": "..."
}
```

Endpoint khác:
- `GET /api/health`
- `POST /api/license/verify`
- `POST /api/admin/login`
- `POST /api/admin/logout`
- `GET /api/admin/me`
- `POST /api/admin/keys` — tạo key; body `{"durationDays":7}` (chấp nhận 7, 30, 90, 365, 0)
- `GET /api/admin/keys` — danh sách key
- `PATCH /api/admin/keys/:id` — khóa/mở khóa bằng `{"active":false}` hoặc gỡ thiết bị bằng `{"unlinkDevice":true}`

## Trước khi đưa lên Internet

- Bắt buộc dùng HTTPS.
- Đổi mật khẩu mặc định và đặt `SESSION_SECRET` ngẫu nhiên dài ít nhất 32 ký tự.
- Không đưa `.env` lên Git hoặc chia sẻ công khai.
- Dữ liệu hiện được lưu trong `data/licenses.json`; hãy sao lưu thư mục `data`.
- Cấu hình session store bền vững (Redis hoặc store tương đương) khi chạy production nhiều tiến trình.
- Đây là bộ quản lý độc lập; không được tích hợp vào phần mềm/game của bên thứ ba nếu bạn không có quyền sửa đổi.
