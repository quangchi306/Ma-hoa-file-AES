# AES File Encryptor

Ung dung Python ma hoa/giai ma file cuc bo bang AES voi giao dien Tkinter.

## Chuc nang chinh

- AES-128 / AES-192 / AES-256
- Che do ECB, CBC, CFB, OFB
- PKCS7 padding cho ECB/CBC
- Khong padding cho CFB/OFB vi day la cac che do stream-like
- Xu ly file theo chunk de ho tro file lon
- IV ngau nhien cho CBC/CFB/OFB
- Luu khoa ra file `.akey` duoc bao ve bang PBKDF2 + salt + AES-CBC + HMAC-SHA256
- Giao dien Tkinter co chon file, chon mode, nhap/tao khoa, luu/nap khoa, progress bar
- Bo test kiem tra dung dan va so sanh voi OpenSSL
- Script benchmark cho 1KB / 1MB / 100MB va 4 mode

## Cau truc moi

```text
aes_file_encryptor/
|-- main.py
|-- requirements.txt
|-- README.md
|-- core/
|   |-- __init__.py
|   |-- aes_engine.py
|   |-- file_format.py
|   |-- file_processor.py
|   `-- key_manager.py
|-- ui/
|   |-- __init__.py
|   `-- app.py
|-- tests/
|   `-- test_backend.py
`-- scripts/
    |-- benchmark.py
    `-- openssl_compare.py
```

## Vai tro tung module

- `main.py`: entry point, chay giao dien.
- `core/aes_engine.py`: API ma hoa/giai ma bytes, validate mode/key/IV, padding.
- `core/file_format.py`: dinh nghia header file `.aes`, mode id, original size, IV.
- `core/file_processor.py`: ma hoa/giai ma file theo chunk, doc/ghi header.
- `core/key_manager.py`: luu/nap file khoa `.akey` duoc bao ve bang mat khau.
- `ui/app.py`: giao dien Tkinter.
- `tests/test_backend.py`: unittest backend va OpenSSL compatibility.
- `scripts/benchmark.py`: benchmark 4 mode.
- `scripts/openssl_compare.py`: script doi chieu OpenSSL.

## Cai dat

```bash
python -m pip install -r requirements.txt
```

## Chay ung dung

```bash
python main.py
```

## Chay test

```bash
python -m unittest discover -s tests -v
```

## Chay benchmark

```bash
python scripts/benchmark.py
```

Co the chon mode benchmark:

```bash
python scripts/benchmark.py --modes CBC CFB OFB ECB --key-size 256
```

## So sanh voi OpenSSL

```bash
python scripts/openssl_compare.py
```

## Dinh dang file ma hoa `.aes`

Header version 2 co kich thuoc 32 byte:

- 4 byte magic: `AESF`
- 1 byte version: `2`
- 1 byte mode: `1=ECB`, `2=CBC`, `3=CFB`, `4=OFB`
- 2 byte key size: `128/192/256`
- 8 byte original size: kich thuoc plaintext ban dau
- 16 byte IV: zero neu dung ECB, IV ngau nhien neu dung CBC/CFB/OFB
- Phan sau header la ciphertext

## Luu y bao mat

- ECB chi nen dung cho muc dich hoc tap/so sanh, khong nen dung cho file that.
- CBC/CFB/OFB can IV ngau nhien va project da tu sinh IV khi ma hoa.
- File `.akey` co HMAC de phat hien sai mat khau hoac file khoa bi sua.
- File `.aes` hien chua co HMAC/toan ven toan file. Neu can nang cap bao mat thuc te, nen them Encrypt-then-MAC hoac chuyen sang AES-GCM.
