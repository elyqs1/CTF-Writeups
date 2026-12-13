# WannaGame_Freshman_2026 - Classified document

## Description

<img width="1296" height="221" alt="image" src="https://github.com/user-attachments/assets/a6620966-06b3-456e-855e-0952dfc12960" />


## Lời giải

Theo kịch bản, một nhân viên đã zip một file với mật khẩu, sau đó gửi mật khẩu tới một website.

Vậy nhân viên này đã sử dụng công cụ nén nào đó để nén file đó với mật khẩu.

Sử dụng `volatility 3` plugin `windows.consoles` hay `windows.cmdscan` để kiểm tra xem nhân viên này có thao tác zip file này với password trên CLI hay không

<img width="1334" height="118" alt="image" src="https://github.com/user-attachments/assets/cbfda9de-41da-48b0-8337-46e766ba7542" />

Hai cách trên sử dụng không được. Thử kiểm tra với plugin `windows.cmdline`. 

<img width="1647" height="172" alt="image" src="https://github.com/user-attachments/assets/3f89158e-0371-4003-ade0-30ef0f795380" />

Trích xuất được

`4276    WinRAR.exe      "C:\Program Files\WinRAR\WinRAR.exe" "C:\Users\NG_Bao\Downloads\DontOpenItPls.rar"`

Nhân viên `NG_Bao` đã mở `DontOpenItPls.rar` bằng tiến trình `WinRAR.exe`

Tiến hành extract `DontOpenItPls.rar` bằng plugin `windows.filescan` và `windows.dumpfiles`.

<img width="1647" height="172" alt="image" src="https://github.com/user-attachments/assets/3f89158e-0371-4003-ade0-30ef0f795380" />

Thu được 

<img width="1401" height="64" alt="image" src="https://github.com/user-attachments/assets/9ad30012-752e-40e0-a068-6c9e59308405" />

Password để unzip nằm ở một website nào đó, sử dụng `memprocFS` tool để extract toàn bộ lịch sử duyệt web của `NG_Bao`: 

`$ memprocfs -device memory.dmp -forensic 1`

Thu được lịch sử:

<img width="1375" height="94" alt="image" src="https://github.com/user-attachments/assets/9be3d42d-8c6a-4af5-9b6a-15dccbb6439b" />

Truy cập https://pastebin.com/pzNeLZGG, thu được password để unzip: `ABCVhasdlkjq@@!!!1234`

Tệp sau khi unzip thu được flag: `W1{1_l0v3_M3m0ry_f0r3ns1c!!}`



