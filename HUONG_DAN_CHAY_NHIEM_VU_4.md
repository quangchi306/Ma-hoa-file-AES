# HƯỚNG DẪN CHẠY NHIỆM VỤ 4 - KIỂM THỬ & ĐÁNH GIÁ

File này hướng dẫn chạy phần Nhiệm vụ 4 đã được viết tiếp trực tiếp vào project gốc `Ma-hoa-file-AES-main`.

## 1. Mở đúng thư mục project

Trong PowerShell, vào đúng thư mục chứa `main.py`:

```powershell
cd D:\Ma-hoa-file-AES-main\Ma-hoa-file-AES-main
```

Kiểm tra thư mục:

```powershell
dir
```

Bạn cần thấy các file/thư mục như:

```text
main.py
core
ui
tests
scripts
nhiem_vu_4.py
requirements.txt
```

## 2. Cài thư viện

```powershell
python -m pip install -r requirements.txt
```

Project dùng thư viện chính là `pycryptodome`.

## 3. Chạy toàn bộ Nhiệm vụ 4

Lệnh đầy đủ:

```powershell
python nhiem_vu_4.py all
```

Lệnh này sẽ tự động chạy 3 phần:

1. Test cases kiểm tra đúng đắn.
2. So sánh output với OpenSSL.
3. Đo thời gian mã hóa/giải mã file 1KB, 1MB và 100MB.

## 4. Chạy nhanh khi không muốn đợi file 100MB

```powershell
python nhiem_vu_4.py all --quick
```

Lệnh này chỉ đo 1KB và 1MB, dùng để kiểm tra nhanh. Khi đưa vào báo cáo nên chạy lệnh đầy đủ `python nhiem_vu_4.py all`.

## 5. Chạy từng phần riêng

### 5.1. Chạy test cases

```powershell
python nhiem_vu_4.py test
```

Hoặc chạy trực tiếp bằng unittest:

```powershell
python -m unittest discover -s tests -v
```

Kết quả mong đợi:

```text
OK
```

### 5.2. So sánh với OpenSSL

```powershell
python nhiem_vu_4.py openssl
```

Hoặc:

```powershell
python scripts\openssl_compare.py
```

Lưu ý: máy cần cài OpenSSL và thêm vào PATH. Nếu chưa có OpenSSL, phần này sẽ không chạy được.

### 5.3. Benchmark thời gian

```powershell
python nhiem_vu_4.py benchmark
```

Hoặc:

```powershell
python scripts\benchmark.py
```

Benchmark mặc định dùng AES-CBC, khóa 128-bit, đo file 1KB, 1MB và 100MB.

## 6. Xem kết quả sinh ra

Sau khi chạy xong, kết quả nằm trong thư mục:

```text
task4_results
```

Các file quan trọng:

| File | Ý nghĩa |
|---|---|
| `task4_results\task4_summary.txt` | Tóm tắt kết quả chạy Nhiệm vụ 4 |
| `task4_results\benchmark_results.csv` | Bảng thời gian mã hóa/giải mã |
| `task4_results\openssl_compare_results.csv` | Kết quả so sánh với OpenSSL |

## 7. Đưa kết quả vào báo cáo

Mở file:

```text
BAO_CAO_NHIEM_VU_4_CHI_TIET.docx
```

Sau đó kiểm tra bảng benchmark. Nếu bạn chạy lại trên máy của mình, hãy lấy số liệu mới trong:

```text
task4_results\benchmark_results.csv
```

và cập nhật vào bảng báo cáo nếu cần.

## 8. Ghi chú quan trọng về so sánh OpenSSL

File `.aes` của project không giống hoàn toàn file output OpenSSL vì project có thêm header 32 byte ở đầu file. Header này lưu thông tin:

- Magic `AESF`
- Version
- Mode AES
- Độ dài khóa
- Kích thước file gốc
- IV

Vì vậy, khi so sánh với OpenSSL, chương trình đã bỏ 32 byte header đầu tiên rồi mới so sánh phần ciphertext. Đây là cách so sánh đúng.
