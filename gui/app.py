"""PyQt6 desktop application for SecureFile Lite.

Two tabs: "Encrypt / Decrypt" and "Audit Log". Crypto work runs in a
background QThread so the window stays responsive, and a progress bar
tracks multi-file folder operations.
"""

import sys
from pathlib import Path

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QFileDialog, QGridLayout, QGroupBox, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox, QProgressBar,
    QPushButton, QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget,
)

from core import audit, operations


class Worker(QThread):
    """Runs one encrypt/decrypt operation off the UI thread."""

    progress = pyqtSignal(int, int, str)
    finished_ok = pyqtSignal(str)
    failed = pyqtSignal(str)

    def __init__(self, mode: str, path: Path, password: str, delete_original: bool):
        super().__init__()
        self.mode = mode
        self.path = path
        self.password = password
        self.delete_original = delete_original

    def run(self) -> None:
        try:
            report = self._progress_callback
            if self.path.is_dir():
                if self.mode == "encrypt":
                    done = operations.encrypt_folder(
                        self.path, self.password, self.delete_original, report)
                    self.finished_ok.emit(f"Encrypted {len(done)} file(s) in folder")
                else:
                    done = operations.decrypt_folder(self.path, self.password, report)
                    self.finished_ok.emit(f"Decrypted {len(done)} file(s) in folder")
            else:
                if self.mode == "encrypt":
                    out = operations.encrypt_file(
                        self.path, self.password, self.delete_original)
                else:
                    out = operations.decrypt_file(self.path, self.password)
                self.finished_ok.emit(f"Created {out.name}")
        except Exception as exc:
            self.failed.emit(str(exc))

    def _progress_callback(self, done: int, total: int, name: str) -> None:
        self.progress.emit(done, total, name)


class CryptoTab(QWidget):
    """Tab 1: file/folder selection, password entry and the two actions."""

    def __init__(self):
        super().__init__()
        self.worker: Worker | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        target_box = QGroupBox("Target")
        grid = QGridLayout(target_box)
        self.path_edit = QLineEdit()
        self.path_edit.setPlaceholderText("Select a file or folder...")
        browse_file = QPushButton("Browse File")
        browse_folder = QPushButton("Browse Folder")
        browse_file.clicked.connect(self._pick_file)
        browse_folder.clicked.connect(self._pick_folder)
        grid.addWidget(self.path_edit, 0, 0, 1, 2)
        grid.addWidget(browse_file, 1, 0)
        grid.addWidget(browse_folder, 1, 1)
        layout.addWidget(target_box)

        pw_box = QGroupBox("Password")
        pw_grid = QGridLayout(pw_box)
        self.password_edit = QLineEdit()
        self.confirm_edit = QLineEdit()
        for edit in (self.password_edit, self.confirm_edit):
            edit.setEchoMode(QLineEdit.EchoMode.Password)
        pw_grid.addWidget(QLabel("Password:"), 0, 0)
        pw_grid.addWidget(self.password_edit, 0, 1)
        pw_grid.addWidget(QLabel("Confirm (encrypt):"), 1, 0)
        pw_grid.addWidget(self.confirm_edit, 1, 1)
        self.delete_check = QCheckBox("Securely delete original after encryption")
        pw_grid.addWidget(self.delete_check, 2, 0, 1, 2)
        layout.addWidget(pw_box)

        buttons = QHBoxLayout()
        self.encrypt_btn = QPushButton("Encrypt")
        self.decrypt_btn = QPushButton("Decrypt")
        self.encrypt_btn.clicked.connect(lambda: self._start("encrypt"))
        self.decrypt_btn.clicked.connect(lambda: self._start("decrypt"))
        buttons.addWidget(self.encrypt_btn)
        buttons.addWidget(self.decrypt_btn)
        layout.addLayout(buttons)

        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        layout.addWidget(self.progress_bar)
        self.status_label = QLabel("Ready.")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        layout.addStretch()

    def _pick_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select file")
        if path:
            self.path_edit.setText(path)

    def _pick_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select folder")
        if path:
            self.path_edit.setText(path)

    def _validate(self, mode: str) -> Path | None:
        raw = self.path_edit.text().strip()
        if not raw:
            self._warn("Please select a file or folder.")
            return None
        path = Path(raw)
        if not path.exists():
            self._warn("The selected path does not exist.")
            return None
        if not self.password_edit.text():
            self._warn("Please enter a password.")
            return None
        if mode == "encrypt" and self.password_edit.text() != self.confirm_edit.text():
            self._warn("Password and confirmation do not match.")
            return None
        return path

    def _warn(self, message: str) -> None:
        QMessageBox.warning(self, "SecureFile Lite", message)

    def _start(self, mode: str) -> None:
        path = self._validate(mode)
        if path is None:
            return
        self._set_busy(True)
        self.progress_bar.setRange(0, 0)  # busy indicator until progress arrives
        self.status_label.setText(f"{mode.capitalize()}ing {path.name}...")
        self.worker = Worker(mode, path, self.password_edit.text(),
                             self.delete_check.isChecked() and mode == "encrypt")
        self.worker.progress.connect(self._on_progress)
        self.worker.finished_ok.connect(self._on_done)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _set_busy(self, busy: bool) -> None:
        self.encrypt_btn.setEnabled(not busy)
        self.decrypt_btn.setEnabled(not busy)

    def _on_progress(self, done: int, total: int, name: str) -> None:
        self.progress_bar.setRange(0, total)
        self.progress_bar.setValue(done)
        self.status_label.setText(f"Processing {name} ({done}/{total})")

    def _on_done(self, message: str) -> None:
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(1)
        self.status_label.setText(message)
        self._set_busy(False)
        self.password_edit.clear()
        self.confirm_edit.clear()

    def _on_failed(self, message: str) -> None:
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self.status_label.setText(f"Error: {message}")
        self._set_busy(False)


class AuditTab(QWidget):
    """Tab 2: audit log viewer with refresh and clear."""

    COLUMNS = ["Timestamp", "Action", "Filename", "Result", "Detail"]

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        self.table = QTableWidget(0, len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels(self.COLUMNS)
        self.table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table)
        buttons = QHBoxLayout()
        refresh_btn = QPushButton("Refresh")
        clear_btn = QPushButton("Clear Log")
        refresh_btn.clicked.connect(self.refresh)
        clear_btn.clicked.connect(self._clear)
        buttons.addWidget(refresh_btn)
        buttons.addWidget(clear_btn)
        layout.addLayout(buttons)
        self.refresh()

    def refresh(self) -> None:
        events = list(reversed(audit.read_events()))  # newest first
        self.table.setRowCount(len(events))
        for row, event in enumerate(events):
            values = [
                event.get("timestamp", ""),
                event.get("action", ""),
                event.get("filename", ""),
                "success" if event.get("success") else "FAILED",
                event.get("detail", ""),
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.table.setItem(row, col, item)

    def _clear(self) -> None:
        answer = QMessageBox.question(self, "Clear log",
                                      "Delete all audit log entries?")
        if answer == QMessageBox.StandardButton.Yes:
            audit.clear_log()
            self.refresh()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SecureFile Lite")
        self.resize(640, 460)
        tabs = QTabWidget()
        self.crypto_tab = CryptoTab()
        self.audit_tab = AuditTab()
        tabs.addTab(self.crypto_tab, "Encrypt / Decrypt")
        tabs.addTab(self.audit_tab, "Audit Log")
        tabs.currentChanged.connect(self._on_tab_changed)
        self.setCentralWidget(tabs)

    def _on_tab_changed(self, index: int) -> None:
        if index == 1:
            self.audit_tab.refresh()


def run_gui() -> int:
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    return app.exec()
