from __future__ import annotations

import threading
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from core.aes_engine import (
    AESError,
    InvalidKeyLengthError,
    InvalidModeError,
    InvalidPaddingError,
    generate_random_key,
    parse_user_key,
)
from core.file_processor import (
    FileProcessorError,
    decrypt_file,
    decrypt_paths,
    decrypt_directory,
    encrypt_file,
    encrypt_paths,
    encrypt_directory,
    inspect_encrypted_file,
    suggest_decrypted_output_path,
    suggest_encrypted_output_path,
)
from core.file_format import FileFormatError
from core.key_manager import (
    AuthenticationError,
    KeyFileFormatError,
    KeyManagerError,
    load_protected_key,
    save_protected_key,
)


class AESFileApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("AES File Encryptor")
        self.root.geometry("760x420")
        self.root.minsize(720, 400)
        self.selected_paths: list[Path] = []
        self.archive_folder_var = tk.BooleanVar(value=False)
        self.unpack_folder_var = tk.BooleanVar(value=False)

        self.file_path_var = tk.StringVar()
        self.mode_var = tk.StringVar(value="CBC")
        self.key_size_var = tk.StringVar(value="256")
        self.key_input_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Sẵn sàng.")
        self.progress_var = tk.DoubleVar(value=0.0)
        self.is_busy = False

        self._build_ui()
        self._bind_events()
        self._update_action_states()

    def _build_ui(self) -> None:
        padding = {"padx": 12, "pady": 8}
        main = ttk.Frame(self.root)
        main.pack(fill="both", expand=True)

        title = ttk.Label(main, text="Mã hóa/Giải mã file bằng AES", font=("Segoe UI", 16, "bold"))
        title.pack(anchor="w", **padding)

        container = ttk.Frame(main)
        container.pack(fill="both", expand=True, padx=12, pady=8)
        container.columnconfigure(1, weight=1)

        ttk.Label(container, text="File:").grid(row=0, column=0, sticky="w", padx=8, pady=8)
        self.file_entry = ttk.Entry(container, textvariable=self.file_path_var)
        self.file_entry.grid(row=0, column=1, sticky="ew", padx=8, pady=8)
        self.browse_button = ttk.Button(container, text="Chọn file...", command=self._choose_file)
        self.browse_button.grid(row=0, column=2, sticky="ew", padx=8, pady=8)
        self.browse_multi_button = ttk.Button(container, text="Chọn nhiều file...", command=self._choose_multiple_files)
        self.browse_multi_button.grid(row=0, column=3, sticky="ew", padx=4, pady=8)
        self.browse_folder_button = ttk.Button(container, text="Chọn thư mục...", command=self._choose_folder)
        self.browse_folder_button.grid(row=0, column=4, sticky="ew", padx=4, pady=8)

        ttk.Label(container, text="Chế độ AES:").grid(row=1, column=0, sticky="w", padx=8, pady=8)
        self.mode_combo = ttk.Combobox(container, textvariable=self.mode_var, values=["CBC", "CFB", "OFB", "ECB"], state="readonly")
        self.mode_combo.grid(row=1, column=1, sticky="w", padx=8, pady=8)

        ttk.Label(container, text="Độ dài khóa:").grid(row=2, column=0, sticky="w", padx=8, pady=8)
        self.key_size_combo = ttk.Combobox(container, textvariable=self.key_size_var, values=["128", "192", "256"], state="readonly")
        self.key_size_combo.grid(row=2, column=1, sticky="w", padx=8, pady=8)

        ttk.Label(container, text="Khóa (hex hoặc text):").grid(row=3, column=0, sticky="nw", padx=8, pady=8)
        self.key_entry = ttk.Entry(container, textvariable=self.key_input_var)
        self.key_entry.grid(row=3, column=1, sticky="ew", padx=8, pady=8)

        key_button_frame = ttk.Frame(container)
        key_button_frame.grid(row=3, column=2, sticky="nsew", padx=8, pady=8)
        self.generate_key_button = ttk.Button(key_button_frame, text="Tạo khóa", command=self._generate_key)
        self.generate_key_button.pack(fill="x", pady=2)
        self.save_key_button = ttk.Button(key_button_frame, text="Lưu khóa", command=self._save_key_file)
        self.save_key_button.pack(fill="x", pady=2)
        self.load_key_button = ttk.Button(key_button_frame, text="Nạp khóa", command=self._load_key_file)
        self.load_key_button.pack(fill="x", pady=2)
        folder_options_frame = ttk.Frame(container)
        folder_options_frame.grid(row=4, column=0, columnspan=4, sticky="ew", padx=8, pady=(0, 8))

        self.archive_folder_check = ttk.Checkbutton(
            folder_options_frame,
            text="Đóng gói cả thư mục thành 1 file .aes (giữ cấu trúc, gồm thư mục con rỗng)",
            variable=self.archive_folder_var,
        )
        self.archive_folder_check.pack(anchor="w", pady=(0, 4))

        self.unpack_folder_check = ttk.Checkbutton(
            folder_options_frame,
            text="File đã chọn là 1 thư mục được đóng gói (giải mã ra thư mục)",
            variable=self.unpack_folder_var,
        )
        self.unpack_folder_check.pack(anchor="w")

        info_text = (
            "Gợi ý: nếu nhập chuỗi hex đúng độ dài, chương trình dùng trực tiếp. "
            "Nếu nhập text thường, chương trình sẽ băm SHA-256 rồi cắt theo độ dài khóa đã chọn."
        )
        ttk.Label(container, text=info_text, wraplength=620, foreground="#444444").grid(
            row=5, column=0, columnspan=3, sticky="w", padx=8, pady=(0, 12)
        )

        action_frame = ttk.Frame(container)
        action_frame.grid(row=6, column=0, columnspan=3, sticky="ew", padx=8, pady=8)
        action_frame.columnconfigure(0, weight=1)
        action_frame.columnconfigure(1, weight=1)
        self.encrypt_button = ttk.Button(action_frame, text="Mã hóa", command=self._handle_encrypt)
        self.encrypt_button.grid(row=0, column=0, sticky="ew", padx=6)
        self.decrypt_button = ttk.Button(action_frame, text="Giải mã", command=self._handle_decrypt)
        self.decrypt_button.grid(row=0, column=1, sticky="ew", padx=6)

        self.progress = ttk.Progressbar(container, variable=self.progress_var, maximum=100)
        self.progress.grid(row=7, column=0, columnspan=3, sticky="ew", padx=8, pady=(16, 8))

        status_frame = ttk.LabelFrame(container, text="Trạng thái")
        status_frame.grid(row=8, column=0, columnspan=3, sticky="nsew", padx=8, pady=8)
        status_frame.columnconfigure(0, weight=1)
        self.status_label = ttk.Label(status_frame, textvariable=self.status_var, wraplength=660)
        self.status_label.grid(row=0, column=0, sticky="w", padx=10, pady=10)

    def _bind_events(self) -> None:
        self.file_path_var.trace_add("write", lambda *_: self._update_action_states())
        self.key_input_var.trace_add("write", lambda *_: self._update_action_states())

    def _update_action_states(self) -> None:
        has_file = bool(self.selected_paths)
        has_key = bool(self.key_input_var.get().strip())
        can_run = (not self.is_busy) and has_file and has_key
        self.encrypt_button.configure(state="normal" if can_run else "disabled")
        self.decrypt_button.configure(state="normal" if can_run else "disabled")
        self.archive_folder_check.configure(state="disabled" if self.is_busy else "normal")
        self.unpack_folder_check.configure(state="disabled" if self.is_busy else "normal")

        key_buttons_state = "disabled" if self.is_busy else "normal"
        browse_state = "disabled" if self.is_busy else "normal"
        self.browse_button.configure(state=browse_state)
        self.generate_key_button.configure(state=key_buttons_state)
        self.save_key_button.configure(state=key_buttons_state)
        self.load_key_button.configure(state=key_buttons_state)
        self.mode_combo.configure(state="disabled" if self.is_busy else "readonly")
        self.key_size_combo.configure(state="disabled" if self.is_busy else "readonly")

    def _set_busy(self, busy: bool) -> None:
        self.is_busy = busy
        self._update_action_states()

    def _set_progress(self, percent: float, message: str) -> None:
        self.progress_var.set(percent)
        self.status_var.set(f"{message} ({percent:.1f}%)")

    def _choose_file(self) -> None:
        path = filedialog.askopenfilename(title="Chọn file cần xử lý")
        if path:
            self.selected_paths = [Path(path)]
            self.file_path_var.set(path)
            self.status_var.set("Đã chọn file.")
            self._inspect_source_file()
    
    def _choose_multiple_files(self) -> None:
        paths = filedialog.askopenfilenames(title="Chọn nhiều file cần xử lý")
        if paths:
            self.selected_paths = [Path(p) for p in paths]
            self.file_path_var.set(f"{len(self.selected_paths)} file đã chọn")
            self.status_var.set(f"Đã chọn {len(self.selected_paths)} file.")

    def _choose_folder(self) -> None:
        path = filedialog.askdirectory(title="Chọn thư mục cần xử lý")
        if path:
            self.selected_paths = [Path(path)]
            self.file_path_var.set(f"Thư mục: {path}")
            self.status_var.set("Đã chọn thư mục.")

    def _inspect_source_file(self) -> None:
        path_text = self.file_path_var.get().strip()
        if not path_text:
            return
        path = Path(path_text)
        if not path.is_file():
            return
        try:
            header = inspect_encrypted_file(path)
        except Exception:
            return
        self.mode_var.set(header.mode)
        self.key_size_var.set(str(header.key_size_bits))
        iv_info = "no IV" if header.mode == "ECB" else f"IV: {header.iv.hex()}"
        self.status_var.set(
            f"Encrypted file detected. Mode: {header.mode}, key: {header.key_size_bits} bit, "
            f"original size: {header.original_size} bytes, {iv_info}."
        )

    def _generate_key(self) -> None:
        key_bits = int(self.key_size_var.get())
        key = generate_random_key(key_bits)
        self.key_input_var.set(key.hex())
        self.status_var.set(f"Đã tạo khóa ngẫu nhiên {key_bits} bit.")

    def _get_current_key(self) -> bytes:
        return parse_user_key(self.key_input_var.get(), int(self.key_size_var.get()))

    def _save_key_file(self) -> None:
        try:
            key = self._get_current_key()
        except Exception as exc:
            messagebox.showerror("Khóa không hợp lệ", str(exc))
            return

        output_path = filedialog.asksaveasfilename(
            title="Lưu file khóa",
            defaultextension=".akey",
            filetypes=[("AES key file", "*.akey"), ("All files", "*.*")],
        )
        if not output_path:
            return

        password = simpledialog.askstring("Mật khẩu", "Nhập mật khẩu để bảo vệ khóa:", show="*")
        if password is None:
            return
        confirm = simpledialog.askstring("Xác nhận", "Nhập lại mật khẩu:", show="*")
        if confirm is None:
            return
        if password != confirm:
            messagebox.showerror("Lỗi", "Hai mật khẩu không khớp.")
            return

        try:
            save_protected_key(key, password, output_path)
        except Exception as exc:
            messagebox.showerror("Lỗi lưu khóa", str(exc))
            return

        self.status_var.set(f"Đã lưu khóa bảo vệ bằng mật khẩu tại: {output_path}")
        messagebox.showinfo("Thành công", "Đã lưu khóa thành công.")

    def _load_key_file(self) -> None:
        input_path = filedialog.askopenfilename(
            title="Nạp file khóa",
            filetypes=[("AES key file", "*.akey"), ("All files", "*.*")],
        )
        if not input_path:
            return

        password = simpledialog.askstring("Mật khẩu", "Nhập mật khẩu để mở khóa:", show="*")
        if password is None:
            return

        try:
            key, metadata = load_protected_key(input_path, password)
        except AuthenticationError as exc:
            messagebox.showerror("Sai mật khẩu", str(exc))
            return
        except Exception as exc:
            messagebox.showerror("Lỗi nạp khóa", str(exc))
            return

        self.key_size_var.set(str(metadata.key_size_bits))
        self.key_input_var.set(key.hex())
        self.status_var.set(f"Đã nạp khóa {metadata.key_size_bits} bit từ file khóa.")
        messagebox.showinfo("Thành công", "Đã nạp khóa thành công.")

    def _default_encrypt_output(self, input_path: Path) -> str:
        return suggest_encrypted_output_path(input_path)

    def _default_decrypt_output(self, input_path: Path) -> str:
        return suggest_decrypted_output_path(input_path)

    def _handle_encrypt(self) -> None:
        try:
            key = self._get_current_key()
        except Exception as exc:
            messagebox.showerror("Khóa không hợp lệ", str(exc))
            return

        if not self.selected_paths:
            messagebox.showerror("Lỗi", "Chưa chọn file hoặc thư mục.")
            return

        mode = self.mode_var.get()

        if (
            len(self.selected_paths) == 1
            and self.selected_paths[0].is_dir()
            and self.archive_folder_var.get()
        ):
            input_dir = self.selected_paths[0]
            output_path = filedialog.asksaveasfilename(
                title="Lưu file mã hóa thư mục",
                initialfile=input_dir.name + ".aes",
                defaultextension=".aes",
                filetypes=[("AES encrypted file", "*.aes"), ("All files", "*.*")],
            )
            if not output_path:
                return

            def task() -> str:
                header = encrypt_directory(
                    input_dir=input_dir,
                    output_path=output_path,
                    key=key,
                    mode=mode,
                    progress_callback=lambda p, m: self.root.after(0, self._set_progress, p, m),
                )
                return f"Đã mã hóa thư mục thành công vào 1 file .aes. Chế độ: {header.mode}, khóa: {header.key_size_bits} bit."

            self._run_background_task(task, "Mã hóa thư mục")
            return
        if len(self.selected_paths) == 1 and self.selected_paths[0].is_file():
            input_path = self.selected_paths[0]
            output_path = filedialog.asksaveasfilename(
                title="Lưu file mã hóa",
                initialfile=Path(self._default_encrypt_output(input_path)).name,
                defaultextension=".aes",
                filetypes=[("AES encrypted file", "*.aes"), ("All files", "*.*")],
            )
            if not output_path:
                return

            def task() -> str:
                header = encrypt_file(
                    input_path=input_path,
                    output_path=output_path,
                    key=key,
                    mode=mode,
                    progress_callback=lambda p, m: self.root.after(0, self._set_progress, p, m),
                )
                iv_info = "không dùng IV" if header.mode == "ECB" else f"IV: {header.iv.hex()}"
                return f"Đã mã hóa file thành công. Chế độ: {header.mode}, khóa: {header.key_size_bits} bit, {iv_info}."

            self._run_background_task(task, "Mã hóa")
            return
        
        output_dir = filedialog.askdirectory(title="Chọn thư mục lưu kết quả mã hóa")
        if not output_dir:
            return

        paths_to_process = list(self.selected_paths)

        def task() -> str:
            results = encrypt_paths(
                paths=paths_to_process,
                output_dir=output_dir,
                key=key,
                mode=mode,
                recursive=True,
                progress_callback=lambda p, m: self.root.after(0, self._set_progress, p, m),
            )
            ok = sum(1 for r in results if r.success)
            failed = [r for r in results if not r.success]
            message = f"Đã mã hóa {ok}/{len(results)} file thành công."
            if failed:
                message += f" Có {len(failed)} file lỗi: " + ", ".join(r.input_path.name for r in failed[:5])
                if len(failed) > 5:
                    message += "..."
            return message

        self._run_background_task(task, "Mã hóa")

    def _handle_decrypt(self) -> None:
        try:
            key = self._get_current_key()
        except Exception as exc:
            messagebox.showerror("Khóa không hợp lệ", str(exc))
            return

        if not self.selected_paths:
            messagebox.showerror("Lỗi", "Chưa chọn file hoặc thư mục.")
            return
        
        if (
            len(self.selected_paths) == 1
            and self.selected_paths[0].is_file()
            and self.unpack_folder_var.get()
        ):
            input_path = self.selected_paths[0]
            output_dir = filedialog.askdirectory(title="Chọn thư mục để giải nén kết quả")
            if not output_dir:
                return

            def task() -> str:
                header = decrypt_directory(
                    input_path=input_path,
                    output_dir=output_dir,
                    key=key,
                    progress_callback=lambda p, m: self.root.after(0, self._set_progress, p, m),
                )
                return f"Đã giải mã và giải nén thư mục thành công. Chế độ: {header.mode}, khóa: {header.key_size_bits} bit."

            self._run_background_task(task, "Giải mã thư mục")
            return

        if len(self.selected_paths) == 1 and self.selected_paths[0].is_file():
            input_path = self.selected_paths[0]
            output_path = filedialog.asksaveasfilename(
                title="Lưu file giải mã",
                initialfile=Path(self._default_decrypt_output(input_path)).name,
                filetypes=[("All files", "*.*")],
            )
            if not output_path:
                return

            def task() -> str:
                header = decrypt_file(
                    input_path=input_path,
                    output_path=output_path,
                    key=key,
                    progress_callback=lambda p, m: self.root.after(0, self._set_progress, p, m),
                )
                return f"Đã giải mã thành công. File sử dụng chế độ {header.mode}, khóa {header.key_size_bits} bit."

            self._run_background_task(task, "Giải mã")
            return

        output_dir = filedialog.askdirectory(title="Chọn thư mục lưu kết quả giải mã")
        if not output_dir:
            return

        paths_to_process = list(self.selected_paths)

        def task() -> str:
            results = decrypt_paths(
                paths=paths_to_process,
                output_dir=output_dir,
                key=key,
                recursive=True,
                progress_callback=lambda p, m: self.root.after(0, self._set_progress, p, m),
            )
            ok = sum(1 for r in results if r.success)
            failed = [r for r in results if not r.success]
            message = f"Đã giải mã {ok}/{len(results)} file thành công."
            if failed:
                message += f" Có {len(failed)} file lỗi: " + ", ".join(r.input_path.name for r in failed[:5])
                if len(failed) > 5:
                    message += "..."
            return message

        self._run_background_task(task, "Giải mã")

    def _run_background_task(self, task, title: str) -> None:
        if self.is_busy:
            return

        self.progress_var.set(0)
        self.status_var.set(f"{title} đang được thực hiện...")
        self._set_busy(True)

        def worker() -> None:
            try:
                result_message = task()
            except Exception as exc:
                self.root.after(0, self._finish_task_error, title, exc)
                return
            self.root.after(0, self._finish_task_success, title, result_message)

        threading.Thread(target=worker, daemon=True).start()

    def _finish_task_success(self, title: str, message: str) -> None:
        self._set_busy(False)
        self.progress_var.set(100)
        self.status_var.set(message)
        messagebox.showinfo(title, message)

    @staticmethod
    def _get_friendly_error_message(error: Exception) -> str:
        """Map exception types to user-friendly Vietnamese messages."""
        if isinstance(error, InvalidPaddingError):
            return "Khóa giải mã không đúng hoặc file đã bị thay đổi."
        if isinstance(error, FileFormatError):
            return "File không phải là file đã được mã hóa bởi chương trình này, hoặc file bị hỏng."
        if isinstance(error, InvalidKeyLengthError):
            return "Độ dài khóa không hợp lệ. Khóa phải có kích thước 128, 192 hoặc 256 bit."
        if isinstance(error, InvalidModeError):
            return "Chế độ mã hóa không hợp lệ."
        if isinstance(error, FileProcessorError):
            msg = str(error)
            if "Wrong key" in msg or "wrong key" in msg.lower():
                return "Khóa giải mã không đúng hoặc file đã bị thay đổi."
            if "size" in msg.lower() and "match" in msg.lower():
                return "Giải mã thất bại — khóa không đúng hoặc file đã bị hỏng."
            if "bits" in msg.lower():
                return f"Độ dài khóa không khớp: {msg}"
            return msg
        if isinstance(error, AuthenticationError):
            return "Sai mật khẩu hoặc file khóa đã bị thay đổi."
        if isinstance(error, KeyFileFormatError):
            return "File khóa không hợp lệ hoặc bị hỏng."
        if isinstance(error, KeyManagerError):
            return str(error)
        if isinstance(error, AESError):
            return str(error)
        if isinstance(error, FileNotFoundError):
            return "Không tìm thấy file. Vui lòng kiểm tra lại đường dẫn."
        if isinstance(error, PermissionError):
            return "Không có quyền truy cập file. Vui lòng kiểm tra quyền truy cập."
        if isinstance(error, OSError):
            return "Lỗi đọc/ghi file. Vui lòng kiểm tra ổ đĩa hoặc quyền truy cập."
        return "Đã xảy ra lỗi không xác định. Vui lòng thử lại."

    def _finish_task_error(self, title: str, error: Exception) -> None:
        self._set_busy(False)
        self.progress_var.set(0)
        friendly_msg = self._get_friendly_error_message(error)
        self.status_var.set(f"{title} thất bại: {friendly_msg}")
        messagebox.showerror(title, f"{title} thất bại:\n\n{friendly_msg}")


def launch_app() -> None:
    root = tk.Tk()
    try:
        root.iconname("AES File Encryptor")
    except Exception:
        pass
    AESFileApp(root)
    root.mainloop()


if __name__ == "__main__":
    launch_app()
