# WannaGame_Freshman_2026 - Suspicious transfer

Bài toán cấp file `challenge.pcap`, sử dụng tính năng `Export Object` của `Wireshark`, tải về được `secret.png`. 

Khi mở thử `secret.png`

<img width="60%" height="812" alt="image" src="https://github.com/user-attachments/assets/4063e18b-1f8f-4294-96c4-1cfdda858229" />

Lấy hexdump của nó để kiểm tra xem có bị chỉnh sửa dẫn đến bị lỗi hay không bằng. Sử dụng https://hexed.it/ để edit.

Các bytes đầu tiên của file

<img width="759" height="191" alt="image" src="https://github.com/user-attachments/assets/c3a4b539-f8d6-44d6-b1e9-778f00033f84" />

Tham khảo tại https://blog.berkankutuk.dk/14_png_forensics, thấy bytes tại vị trí của `PNG IHDR chunk` bị viết in thường thành `ihdr`, 
nên mình cần sửa 4 bytes đó để biến in hoa theo chuẩn của PNG IHDR chunk.

Sau khi sửa lại, bức ảnh được phục hồi và thu được flag

<img width="474" height="496" alt="Secret_ok" src="https://github.com/user-attachments/assets/390187c6-61fd-4736-bc8d-f6cd9aa5f4f7" />


