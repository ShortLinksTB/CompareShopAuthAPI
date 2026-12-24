# Kiểm tra ForwardedHeaders và IP đầu vào

Ngày kiểm tra: 2026-12-24. Phạm vi: mã CompareShopAuthAPI tại nhánh làm việc dựa trên `dev` (HEAD `0a2d865d0400fe59b1ddcf703942a4fe9ae2e759`) và cấu hình Helm `main` được checkout cho lần rà soát. Không thay đổi code chạy hay cấu hình triển khai.

## 1. Mã và cấu hình

- `Program.cs` không đăng ký `ForwardedHeadersOptions` và không gọi `UseForwardedHeaders`. Middleware hiện có gồm timing, CORS, authentication và authorization.
- Không thấy cấu hình `KnownProxies`, `KnownNetworks` hoặc `ForwardLimit` trong mã ứng dụng.
- Dockerfile chỉ đặt cổng HTTP 8080; không đặt `ASPNETCORE_FORWARDEDHEADERS_ENABLED`.
- Helm `charts/compareshop-auth-api/templates/deployment.yaml` không render biến `ASPNETCORE_FORWARDEDHEADERS_ENABLED`. Cả `values-dev.yaml` và `values-prd.yaml` cũng không khai báo biến này.
- Không có thư mục/manifest `deploy/` trong checkout CompareShopAuthAPI.
- Vì ứng dụng không bật forwarded headers, `HttpContext.Connection.RemoteIpAddress` không được ứng dụng thay bằng giá trị từ `X-Forwarded-For`. Header được gửi tới ứng dụng tự nó không làm thay đổi `RemoteIpAddress`.

## 2. Đường request và headers

Helm xác nhận host dev `auth-compareshop-dev.devivu.fun` và host prd `auth.sogia.shop` được khai báo trên Kubernetes Ingress class `nginx`, rồi chuyển tiếp tới Service của API. README Argo CD của Helm nói cấu hình DNS/Ingress bên ngoài các Application manifest và Cloudflare routing được quản lý riêng; tài liệu repo cũng nhắc Cloudflare Tunnel routing nói chung.

Do đó, repo xác nhận được phần host → nginx Ingress → Service/pod, nhưng không ghi cấu hình Cloudflare route cụ thể cho hai host này hoặc cách tunnel nối vào ingress. Không thể kết luận từ checkout rằng request đi qua Cloudflare proxy hay Cloudflare Tunnel theo một cấu hình cụ thể. Repo cũng không chứng minh header `CF-Connecting-IP`, `X-Forwarded-For` hay `X-Real-IP` chắc chắn được gửi tới pod, cũng không xác định thành phần nào đặt/ghi đè từng header. Cần cấu hình Cloudflare và ingress đang chạy để xác nhận các điểm này; không suy đoán từ hành vi mặc định của sản phẩm.

## 3. Đo trên dev

Đã gửi một POST tới `/api/v1/auth/login` với email không tồn tại, password sai và User-Agent duy nhất `qc-GOOD-59-fh-a81c3e`, dùng User-Agent trình duyệt; response là HTTP 401 (đúng nhánh thông tin xác thực không hợp lệ). Request không gửi header IP giả lập hay header bypass.

Không có quyền truy cập DBA hoặc kênh SELECT tới database CompareShopAuth trong phiên kiểm tra này, nên không đọc được dòng `AuthEvents` mới nhất theo User-Agent. **Phân loại IP: chưa đo.** Không suy ra IP lưu trong DB từ response HTTP hoặc mã nguồn.

## 4. Hệ quả và phương án để owner cân nhắc

`AuthEndpointAdapter.ReadContext` lấy `RemoteIpAddress` làm `AuthRequestContext.RemoteIp`. `LoginUseCase` dùng giá trị này làm khóa `login:ip` của giới hạn tốc độ và truyền nó cho Turnstile; nếu đăng nhập thất bại, sự kiện `login_failed` lưu cùng giá trị vào `AuthEvents.IpAddress`. Các luồng đăng ký, resend verification và forgot password cũng đưa cùng RemoteIp cho Turnstile và/hoặc giới hạn theo IP. Nếu giá trị thực tế là IP proxy dùng chung, giới hạn theo IP có thể gom người dùng vào cùng một khóa và Turnstile nhận IP proxy; nếu đó là địa chỉ người dùng thì `AuthEvents` lưu địa chỉ đó. Đo DB cần thiết để xác định hành vi thực tế.

Các lựa chọn sửa dưới đây chỉ để owner quyết định; chưa triển khai:

1. **Bật ASP.NET Core Forwarded Headers có giới hạn tin cậy.** Cấu hình `ForwardedHeadersOptions` cho `X-Forwarded-For`, giới hạn `ForwardLimit`, và chỉ tin `KnownNetworks`/`KnownProxies` đúng với proxy trực tiếp; sau đó đặt middleware trước khi tạo `AuthRequestContext`. Công sức vừa: cần xác minh dải proxy thực tế ở dev/prd và cập nhật cấu hình/deploy. Rủi ro cao nếu trust list quá rộng hoặc không đúng topology: client có thể giả mạo chuỗi forwarded header để ảnh hưởng rate limit, sự kiện và Turnstile.
2. **Đọc `CF-Connecting-IP` qua adapter có kiểm soát.** Chỉ chấp nhận header khi request đến từ proxy/tunnel đáng tin và đường vào được giới hạn tương ứng; nếu không, header có thể bị client tự gửi. Công sức vừa đến cao vì cần xác minh Cloudflare mode, proxy trực tiếp, hành vi trên dev/prd và kiểm thử. Rủi ro giả mạo IP nếu không chặn đường gọi trực tiếp hoặc không xác thực proxy.
3. **Giữ RemoteIp hiện tại cho đến khi có bằng chứng runtime và chấp nhận giới hạn.** Không phát sinh thay đổi triển khai, nhưng chưa giải quyết được rủi ro nếu phép đo xác nhận IP proxy dùng chung.

Trước khi chọn phương án, cần đo DB dev bằng SELECT do DBA thực hiện và xác nhận cấu hình route/header đang chạy. Không ghi địa chỉ IP vào tài liệu hoặc comment.
