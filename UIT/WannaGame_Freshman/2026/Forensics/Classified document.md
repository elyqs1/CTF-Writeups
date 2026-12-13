# WannaGame_Freshman_2026 - Classified document

Description

<img width="1296" height="221" alt="image" src="https://github.com/user-attachments/assets/a6620966-06b3-456e-855e-0952dfc12960" />

Theo kịch bản, một nhân viên đã zip một file với mật khẩu, sau đó gửi mật khẩu tới một website.

Vậy nhân viên này đã sử dụng công cụ nén nào đó để nén file đó với mật khẩu.
Kiểm tra với tool Volatility 3 với plugin `windows.cmdline`. Trích xuất được

`4276    WinRAR.exe      "C:\Program Files\WinRAR\WinRAR.exe" "C:\Users\NG_Bao\Downloads\DontOpenItPls.rar"`

Nhân viên `NG_Bao` đã mở `DontOpenItPls.rar` bằng tiến trình `WinRAR.exe`

Tiến hành extract `DontOpenItPls.rar` bằng plugin `windows.filescan` và `windows.dumpfiles`.

<img width="1588" height="178" alt="image" src="https://github.com/user-attachments/assets/1853d457-610f-48c3-99d6-2b911872d380" />

Xuất hiện lỗi `Error dumping file`, chứng tỏ không thể extract `DontOpenItPls.rar` bằng cách này

