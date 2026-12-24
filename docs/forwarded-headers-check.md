# Kiểm tra forwarded headers và IP trong CompareShopAuthAPI

Ngày rà soát: 2026-12-24. Nhánh mã: `dev` tại thời điểm checkout của GOOD-59. Không thay đổi code chạy hoặc cấu hình triển khai.

## 1. Mã và cấu hình ứng dụng

Trong `Program.cs` không có lời gọi `UseForwardedHeaders`, đăng ký `ForwardedHeadersOptions` hay cấu hình `KnownProxies`, `KnownNetworks`, `ForwardLimit`. `Dockerfile` chỉ đặt `ASPNETCORE_HTTP_PORTS=8080`; không đặt `ASPNETCORE_FORWARDEDHEADERS_ENABLED`. Helm chart `charts/compareshop-auth-api` cũng không khai báo biến này trong deployment; đã rà `values-dev.yaml`, `values-prd.yaml` và template deployment. Repo CompareShopAuthAPI không có thư mục `deploy/`.

`Http/AuthEndpointAdapter.cs` tạo request context từ `HttpContext.Connection.RemoteIpAddress`. ASP.NET Core không tự tin `X-Forwarded-For` nếu Forwarded Headers Middleware chưa được bật và proxy tin cậy chưa cấu hình; vì vậy mã hiện tại dùng địa chỉ kết nối mà Kestrel nhận được. Chưa có bằng chứng tĩnh rằng giá trị này chính là IP người dùng.

## 2. Đường request qua proxy

Helm khai báo host ingress cho dev và prd, ingress class `nginx`, route `/` tới Service API. `argocd/README.md` nói rõ định tuyến Cloudflare được quản lý riêng. Các file được rà trong hai repo không mô tả đủ tuyến Cloudflare → ingress → pod hoặc cấu hình origin request/header của Cloudflare tunnel/proxy. Do đó chưa thể xác nhận từ repo header `CF-Connecting-IP`, `X-Forwarded-For` hay `X-Real-IP` nào luôn có, và thành phần nào ghi/ghi đè chúng. Không suy diễn từ tên header hay ingress class.

## 3. Đo trên dev

Request đã gửi ngày 2026-12-24 tới `https://auth-compareshop-dev.devivu.fun/api/v1/auth/login`, với email không tồn tại và User-Agent duy nhất `qc-GOOD-59-fh-K8m2Qx`. Endpoint trả `401 invalid_credentials`. Kết quả đọc AuthEvents: **chưa đo**; đang chờ DBA truy vấn chỉ đọc trên DB CompareShopAuth. DBA cần phân loại `IpAddress` thành: bằng IP đầu ra của người gửi / thuộc dải riêng của cluster (`10.x`, `172.16-31.x`, `192.168.x`) / thuộc dải Cloudflare / khác. Không ghi địa chỉ IP vào tài liệu hoặc comment; cập nhật mục này sau khi có kết quả.

Helm dev không bật cấu hình `turnstile.enabled` (mặc định chart là false), nên cấu hình chart hiện tại không yêu cầu captcha cho request đo. Cần xác nhận lại bằng phản hồi endpoint; không thử bypass nếu Cloudflare chặn.

## 4. Tác động và hướng xử lý có thể cân nhắc

`RemoteIp` được truyền vào xác minh Turnstile (đăng nhập, đăng ký, resend và forgot password), dùng làm phần khóa rate limit IP cho đăng nhập/đăng ký/resend/forgot password, và được ghi thành `AuthEvents.IpAddress`. Nếu giá trị là IP proxy dùng chung, rate limit có thể gom nhiều người dùng vào cùng bucket; Turnstile nhận IP proxy; và AuthEvents lưu IP proxy thay cho IP người dùng. Đây là hệ quả theo luồng code, chưa phải kết luận runtime cho đến khi hoàn tất phép đo.

Các phương án để owner cân nhắc, chưa triển khai:

- Bật `UseForwardedHeaders` với `ForwardedHeadersOptions`, chỉ tin các `KnownNetworks`/`KnownProxies` thực tế của proxy trước pod và đặt `ForwardLimit` phù hợp. Công sức thấp đến vừa; rủi ro cao nếu danh sách trust quá rộng/sai hoặc chuỗi proxy không được hiểu đúng, vì client có thể giả mạo header.
- Đọc `CF-Connecting-IP` có kiểm soát, chỉ khi kết nối đến từ proxy Cloudflare/tunnel đã xác thực và header được proxy đó ghi đè. Công sức vừa; rủi ro cao nếu pod/ingress có thể bị gọi trực tiếp hoặc header không bị ghi đè, dẫn tới giả mạo IP.
- Giữ nguyên `RemoteIpAddress` đến khi có sơ đồ tuyến và phép đo được xác nhận. Công sức không đổi; giữ nguyên rủi ro rate limit, Turnstile và dữ liệu IP nếu phép đo chứng minh đây là proxy dùng chung.

Cần chốt tuyến proxy/header thực tế và kết quả phép đo trước khi chọn phương án. Tài liệu này không đưa ra kết luận pháp lý.
