# CyberGate Auth Bot

C++ tilida yozilgan xavfsiz Telegram autentifikatsiya boti.

## Nima vazifa bajaradi?
- Foydalanuvchilarni ro'yxatdan o'tkazadi va tizimga kiritadi
- Parollarni SHA-256 + Salt bilan shifrlab saqlaydi
- Kirishda 6 xonali 2FA tasdiqlash kodi so'raydi
- 3 marta xato parol terilsa, akkauntni 60 soniyaga bloklaydi
- Maxfiy so'z orqali parolni tiklaydi
- Admin uchun obunachilarni ko'rish va ommaviy xabar yuborish imkoniyati bor

## Ishga tushirish
`main.cpp` faylida `ADMIN_ID` va `token` qiymatlarini kiritib, CMake orqali kompilyatsiya qilinadi.

## Namuna natija
`[2026-12-16] SERVER START: @cybergate_auth_bot`
`[2026-12-16] LOGIN + 2FA SUCCESS: Login=cyber_admin`
