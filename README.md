# Central SSO

Dịch vụ xác thực và quản lý phiên đăng nhập tập trung cho hệ sinh thái các ứng dụng web **DA1–DA4**, triển khai tại `https://central-sso.onrender.com`.

## Vai trò trong hệ thống
- Tiếp nhận luồng đăng nhập từ Central Hub hoặc các ứng dụng vệ tinh kèm `redirect_uri`, cấp phát token xác thực.
- Cung cấp thông tin tài khoản hiện hành qua `GET /api/auth/me` (sử dụng `Authorization: Bearer <token>`).
- Phối hợp với các ứng dụng vệ tinh qua `sso_client.js`, `POST /api/auth/sso-session` (`credentials: "include"`) và `sso_guard.py` để đồng bộ phiên và cập nhật giao diện (`data-sso-username`, `data-guest-banner`, `data-sso-login-btn`).

## Cấu trúc thư mục
- `main.py`: Điểm khởi chạy dịch vụ SSO, định tuyến xác thực, kiểm tra token và phục vụ API.
- `static/`: Thư mục chứa giao diện và tài nguyên tĩnh phía trình duyệt của dịch vụ SSO.
- `sso_central.db`: Cơ sở dữ liệu cục bộ phục vụ lưu trữ dữ liệu tài khoản/phiên của SSO.
- `.env`: Cấu hình biến môi trường cục bộ (không commit secret thật lên Git).
- `requirements.txt`: Danh sách gói thư viện Python phụ thuộc.
- `.python-version`: Phiên bản Python mặc định dùng khi triển khai.
- `.gitignore`: Cấu hình loại trừ file tạm, môi trường ảo và dữ liệu nhạy cảm.
- `.venv/`: Môi trường ảo Python cục bộ của dự án.

## Biến môi trường & lưu ý vận hành (Render)
- `SESSION_SECRET`: Khóa bí mật ký phiên làm việc.
- `COOKIE_SECURE`: Đặt `true` trên môi trường HTTPS.
- `SSO_TIMEOUT`: Thời gian chờ xác minh chéo dịch vụ (khuyến nghị `15.0s` để hạn chế lỗi cold start trên gói miễn phí Render).
- **Lưu ý dữ liệu:** Trên môi trường cloud, cần kiểm tra cách quản lý `sso_central.db` khi tái triển khai để tránh mất dữ liệu tài khoản nếu không gắn storage bền vững.