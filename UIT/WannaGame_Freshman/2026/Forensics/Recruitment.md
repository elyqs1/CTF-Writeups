# WannaGame_Freshman_2026 - Recruitment

## Description

<img width="1057" height="396" alt="image" src="https://github.com/user-attachments/assets/4edb4e3e-476a-497e-97a6-7e34e163cb1c" />

Khi unzip, artifacts bao gồm filesystem của HR và minidump của `python.exe`.

## Phishing data

Tại đường dẫn `\root\Users\Public\Desktop` của HR, xuất hiện 

<img width="983" height="63" alt="image" src="https://github.com/user-attachments/assets/51d38e06-2950-4e5b-a7c9-9f8c1374b4b3" />

Sử dụng online viewer tool `https://www.emlreader.com/` để đọc

<img width="1052" height="921" alt="Screenshot 2026-12-17 174046" src="https://github.com/user-attachments/assets/183a1adf-b951-4cc2-a1fa-9fe49cea6e5f" />

Unzip `CV.zip` với password được cấp, thu được 

<img width="765" height="82" alt="image" src="https://github.com/user-attachments/assets/59d25a12-578b-4d75-be49-8ad1c4fd00b5" />

Dựa vào kịch bản, có thể HR đã click và file này và Enable content, dẫn đến bị dính malware. Từ đó, mình suy ra được `CV.doc` có thể chứa `macros`

Sử dụng tool `olevba` để kiểm tra xem có đoạn script `macros` nào không

<img width="1394" height="1003" alt="image" src="https://github.com/user-attachments/assets/005ce498-318a-4bb4-bd7b-2deba9ae5b73" />







