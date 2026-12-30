"""Windows Service: bảo vệ nền từ lúc máy khởi động, kể cả khi chưa ai đăng nhập.
Xem lỗi trực tiếp (sau khi cài): MiniAVService.exe stop, rồi MiniAVService.exe debug
"""
import os
import sys
import traceback
import servicemanager
import win32event
import win32service
import win32serviceutil

# Xác định đúng thư mục gốc dù chạy từ .py hay .exe (PyInstaller)
if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
os.chdir(BASE_DIR)  # Đảm bảo đường dẫn tương đối (như events.jsonl) luôn nằm đúng thư mục app


class MiniAVService(win32serviceutil.ServiceFramework):
    _svc_name_ = "MiniAntivirusService"
    _svc_display_name_ = "Mini Antivirus Protection Service"
    _svc_description_ = "Dịch vụ bảo vệ thời gian thực và chống phá hoại hệ thống."

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_event)

    def SvcDoRun(self):
        # Báo ngay trạng thái RUNNING cho Windows để không bao giờ bị lỗi timeout 1053
        self.ReportServiceStatus(win32service.SERVICE_RUNNING)
        servicemanager.LogMsg(
            servicemanager.EVENTLOG_INFORMATION_TYPE,
            servicemanager.PYS_SERVICE_STARTED,
            (self._svc_name_, ""),
        )
        try:
            import engine  # nạp ở đây để lỗi import cũng được ghi vào Event Viewer
            protector = engine.Engine()
            protector.start_protection()
            while win32event.WaitForSingleObject(self.stop_event, 10000) == win32event.WAIT_TIMEOUT:
                protector.reload()
            protector.stop()
        except Exception:
            servicemanager.LogErrorMsg(traceback.format_exc())
            raise


if __name__ == "__main__":
    if len(sys.argv) == 1 and getattr(sys, "frozen", False):
        # Khi Windows Service Control Manager (SCM) khởi chạy trực tiếp file .exe
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(MiniAVService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        # Khi chạy lệnh: install, start, stop, remove, debug
        win32serviceutil.HandleCommandLine(MiniAVService)
