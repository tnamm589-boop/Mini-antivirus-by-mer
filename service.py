"""Windows Service: bảo vệ nền từ lúc máy khởi động, kể cả khi chưa ai đăng nhập.
Cài bằng install_service.bat. Xem lỗi trực tiếp (sau khi cài): python service.py stop, rồi python service.py debug
"""
import os, sys, traceback
import servicemanager, win32event, win32service, win32serviceutil

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # dịch vụ khởi chạy từ System32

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
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                              servicemanager.PYS_SERVICE_STARTED, (self._svc_name_, ""))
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
    win32serviceutil.HandleCommandLine(MiniAVService)
