#include <iostream>
#include <vector>
#include <string>
#include <map>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <cctype>
#include <stdexcept>
#include <thread>
#include <chrono>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <tgbot/tgbot.h>

using namespace std;

// ==================== KRIPTOGRAFIYA VA LOGGING (OpenSSL) ====================

string to_hex(const unsigned char* data, size_t len) {
    stringstream ss;
    ss << hex << setfill('0');
    for (size_t i = 0; i < len; ++i) {
        ss << setw(2) << static_cast<int>(data[i]);
    }
    return ss.str();
}

// 16 baytli tasodifiy Salt yaratish
string generate_salt() {
    unsigned char buf[16];
    if (RAND_bytes(buf, sizeof(buf)) != 1) {
        srand(static_cast<unsigned int>(time(nullptr)));
        for (int i = 0; i < 16; ++i) buf[i] = rand() % 256;
    }
    return to_hex(buf, sizeof(buf));
}

// SHA-256(salt + matn) xeshini hisoblash
string sha256_hash(const string& text, const string& salt) {
    string combined = salt + ":" + text;
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, combined.c_str(), combined.size());
    EVP_DigestFinal_ex(ctx, hash, &hash_len);
    EVP_MD_CTX_free(ctx);

    return to_hex(hash, hash_len);
}

// 6 xonali tasodifiy 2FA OTP kod yaratish
string generate_otp() {
    unsigned char buf[4];
    unsigned int num = 0;
    if (RAND_bytes(buf, sizeof(buf)) == 1) {
        num = (buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3];
    } else {
        num = static_cast<unsigned int>(time(nullptr));
    }
    int code = 100000 + (num % 900000);
    return to_string(code);
}

// Vaqt belgisini olish
string current_timestamp() {
    time_t now = time(nullptr);
    tm* ltm = localtime(&now);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", ltm);
    return string(buf);
}

// Xavfsizlik hodisalarini security.log fayliga yozish
void audit_log(const string& event) {
    ofstream log_file("security.log", ios::app);
    string line = "[" + current_timestamp() + "] " + event;
    cout << line << endl;
    if (log_file.is_open()) {
        log_file << line << "\n";
    }
}

// Kuchli parol siyosatini tekshirish
void validate_password_strength(const string& pass) {
    if (pass.length() < 8) {
        throw runtime_error("Parol kamida 8 ta belgidan iborat bo'lishi shart!");
    }
    bool has_upper = false, has_digit = false;
    for (unsigned char c : pass) {
        if (isupper(c)) has_upper = true;
        if (isdigit(c)) has_digit = true;
    }
    if (!has_upper || !has_digit) {
        throw runtime_error("Parolda kamida 1 ta KATTA harf va 1 ta RAQAM bo'lishi shart!");
    }
}

// ==================== MA'LUMOTLAR TUZILMASI VA BAZA ====================

struct Foydalanuvchi {
    int64_t chat_id;
    string ism;
    string username;
    string login;
    string salt;
    string parol_hash;
    string maxfiy_soz_hash;
};

struct Obunachi {
    int64_t chat_id;
    string ism;
    string username;
};

struct BruteForceHolat {
    int xato_urinishlar = 0;
    time_t blok_tugash_vaqti = 0;
};

void obunachilarni_yuklash(vector<Obunachi>& obunachilar) {
    ifstream fayl("subscribers.txt");
    if (!fayl.is_open()) return;
    string qator;
    while (getline(fayl, qator)) {
        if (qator.empty()) continue;
        stringstream ss(qator);
        string id_str, ism, username;
        getline(ss, id_str, '|');
        getline(ss, ism, '|');
        getline(ss, username, '|');
        if (!id_str.empty()) {
            obunachilar.push_back({stoll(id_str), ism, username});
        }
    }
}

void obunachini_saqlash(vector<Obunachi>& obunachilar, int64_t chat_id, const string& ism, const string& username) {
    for (const auto& o : obunachilar) {
        if (o.chat_id == chat_id) return;
    }
    string toza_ism = ism.empty() ? "Noma'lum" : ism;
    string toza_user = username.empty() ? "yo'q" : "@" + username;
    obunachilar.push_back({chat_id, toza_ism, toza_user});

    ofstream fayl("subscribers.txt", ios::app);
    if (fayl.is_open()) {
        fayl << chat_id << "|" << toza_ism << "|" << toza_user << "\n";
    }
    audit_log("YANGI OBUNACHI: ID=" + to_string(chat_id) + " (" + toza_ism + ", " + toza_user + ")");
}

void foydalanuvchilarni_yuklash(vector<Foydalanuvchi>& foydalanuvchilar) {
    ifstream fayl("users_secure.txt");
    if (!fayl.is_open()) return;
    string qator;
    while (getline(fayl, qator)) {
        if (qator.empty()) continue;
        stringstream ss(qator);
        string id_str, ism, username, login, salt, p_hash, m_hash;
        getline(ss, id_str, '|');
        getline(ss, ism, '|');
        getline(ss, username, '|');
        getline(ss, login, '|');
        getline(ss, salt, '|');
        getline(ss, p_hash, '|');
        getline(ss, m_hash, '|');
        if (!id_str.empty() && !login.empty()) {
            foydalanuvchilar.push_back({stoll(id_str), ism, username, login, salt, p_hash, m_hash});
        }
    }
}

void foydalanuvchilarni_saqlash(const vector<Foydalanuvchi>& foydalanuvchilar) {
    ofstream fayl("users_secure.txt", ios::trunc);
    if (!fayl.is_open()) return;
    for (const auto& f : foydalanuvchilar) {
        fayl << f.chat_id << "|" << f.ism << "|" << f.username << "|"
             << f.login << "|" << f.salt << "|" << f.parol_hash << "|" << f.maxfiy_soz_hash << "\n";
    }
}

int topish(const vector<Foydalanuvchi>& foydalanuvchilar, const string& login) {
    for (int i = 0; i < (int)foydalanuvchilar.size(); ++i) {
        if (foydalanuvchilar[i].login == login) return i;
    }
    return -1;
}

// ==================== KLAVIATURA TUGMALARI (UI) ====================

TgBot::KeyboardButton::Ptr tugma_yaratish(const string& matn) {
    auto btn = make_shared<TgBot::KeyboardButton>();
    btn->text = matn;
    return btn;
}

TgBot::ReplyKeyboardMarkup::Ptr asosiy_klaviatura(bool is_admin, bool is_logged_in) {
    auto kb = make_shared<TgBot::ReplyKeyboardMarkup>();
    kb->resizeKeyboard = true;

    if (!is_logged_in) {
        kb->keyboard.push_back({tugma_yaratish("🔐 Kirish"), tugma_yaratish("📝 Ro'yxatdan o'tish")});
        kb->keyboard.push_back({tugma_yaratish("🔑 Parolni tiklash")});
    } else {
        kb->keyboard.push_back({tugma_yaratish("👤 Profil"), tugma_yaratish("🚪 Chiqish")});
    }

    if (is_admin) {
        kb->keyboard.push_back({tugma_yaratish("👥 Obunachilar"), tugma_yaratish("🛡 Foydalanuvchilar")});
        kb->keyboard.push_back({tugma_yaratish("📢 Xabar yuborish"), tugma_yaratish("🗑 Akkauntni o'chirish")});
    }
    return kb;
}

TgBot::ReplyKeyboardMarkup::Ptr bekor_qilish_klaviaturasi() {
    auto kb = make_shared<TgBot::ReplyKeyboardMarkup>();
    kb->resizeKeyboard = true;
    kb->keyboard.push_back({tugma_yaratish("❌ Bekor qilish")});
    return kb;
}

// ==================== FSM HOLATLARI ====================

enum class Qadam {
    KUTISH,
    REG_LOGIN,
    REG_PAROL,
    REG_MAXFIY_SOZ,
    LOGIN_LOGIN,
    LOGIN_PAROL,
    LOGIN_2FA,
    FORGOT_LOGIN,
    FORGOT_MAXFIY_SOZ,
    FORGOT_YANGI_PAROL,
    ADMIN_BROADCAST,
    ADMIN_DELETE_USER
};

struct VaqtinchalikMalumot {
    Qadam qadam = Qadam::KUTISH;
    string login;
    string parol;
    string maxfiy_soz;
    string otp_kod;
};

int main() {
    // 1. O'Z TELEGRAM ID RAQAMINGIZNI KIRITING (@9144193749:AAGvVLQ50E7kSSL8udjjzS1E2i2xciJBSk4):
    const int64_t ADMIN_ID = 7181416274;

    // 2. BOT TOKENINGIZNI KIRITING:
    string token = "9144193749:AAGvVLQ50E7kSSL8udjjzS1E2i2xciJBSk4";

    vector<Foydalanuvchi> foydalanuvchilar;
    vector<Obunachi> obunachilar;
    foydalanuvchilarni_yuklash(foydalanuvchilar);
    obunachilarni_yuklash(obunachilar);

    map<int64_t, VaqtinchalikMalumot> jarayonlar;
    map<int64_t, string> faol_sessiya;
    map<string, BruteForceHolat> login_himoya;

    TgBot::Bot bot(token);

    auto menyuYuborish = [&](int64_t chatId, const string& sarlavha = "Kerakli bo'limni tanlang:") {
        bool is_admin = (chatId == ADMIN_ID);
        bool is_logged = (faol_sessiya.count(chatId) > 0);
        bot.getApi().sendMessage(chatId, sarlavha, nullptr, nullptr, asosiy_klaviatura(is_admin, is_logged));
    };

    // /start buyrug'i
    bot.getEvents().onCommand("start", [&](TgBot::Message::Ptr message) {
        int64_t chatId = message->chat->id;
        string ism = message->from ? message->from->firstName : "";
        string username = message->from ? message->from->username : "";

        obunachini_saqlash(obunachilar, chatId, ism, username);
        jarayonlar[chatId] = VaqtinchalikMalumot{};
        menyuYuborish(chatId, "CyberGate Security tizimiga xush kelibsiz!\nQuyidagi tugmalardan foydalaning:");
    });

    // Barcha xabarlar va tugmalarni qayta ishlash
    bot.getEvents().onAnyMessage([&](TgBot::Message::Ptr message) {
        if (message->text.empty() || message->text == "/start") return;

        int64_t chatId = message->chat->id;
        string ism = message->from ? message->from->firstName : "";
        string username = message->from ? message->from->username : "";
        string matn = message->text;
        bool is_admin = (chatId == ADMIN_ID);
        auto& holat = jarayonlar[chatId];

        // Bekor qilish tugmasi har qanday jarayonni to'xtatadi
        if (matn == "❌ Bekor qilish" || matn == "/cancel") {
            holat = VaqtinchalikMalumot{};
            menyuYuborish(chatId, "Jarayon bekor qilindi.");
            return;
        }

        // Asosiy tugma buyruqlari
        if (matn == "📝 Ro'yxatdan o'tish" || matn == "/register") {
            holat = {Qadam::REG_LOGIN, "", "", "", ""};
            bot.getApi().sendMessage(chatId, "Yangi login kiriting (bo'sh joysiz):", nullptr, nullptr, bekor_qilish_klaviaturasi());
            return;
        }
        if (matn == "🔐 Kirish" || matn == "/login") {
            holat = {Qadam::LOGIN_LOGIN, "", "", "", ""};
            bot.getApi().sendMessage(chatId, "Loginingizni kiriting:", nullptr, nullptr, bekor_qilish_klaviaturasi());
            return;
        }
        if (matn == "🔑 Parolni tiklash" || matn == "/forgot") {
            holat = {Qadam::FORGOT_LOGIN, "", "", "", ""};
            bot.getApi().sendMessage(chatId, "Tiklamoqchi bo'lgan loginingizni kiriting:", nullptr, nullptr, bekor_qilish_klaviaturasi());
            return;
        }
        if (matn == "👤 Profil" || matn == "/profile") {
            if (faol_sessiya.count(chatId)) {
                menyuYuborish(chatId, "✅ Faol sessiya: " + faol_sessiya[chatId] + "\nHimoya: SHA-256 + 2FA faol");
            } else {
                menyuYuborish(chatId, "Avval tizimga kiring.");
            }
            return;
        }
        if (matn == "🚪 Chiqish" || matn == "/logout") {
            if (faol_sessiya.count(chatId)) {
                audit_log("LOGOUT: Login=" + faol_sessiya[chatId] + " ID=" + to_string(chatId));
                faol_sessiya.erase(chatId);
            }
            holat = VaqtinchalikMalumot{};
            menyuYuborish(chatId, "Tizimdan muvaffaqiyatli chiqdingiz.");
            return;
        }

        // ================= ADMIN TUGMALARI =================
        if (is_admin && (matn == "👥 Obunachilar" || matn == "/subs")) {
            if (obunachilar.empty()) {
                menyuYuborish(chatId, "Hozircha obunachilar yo'q.");
                return;
            }
            string royxat = "👥 Obunachilar (" + to_string(obunachilar.size()) + " ta):\n\n";
            for (size_t i = 0; i < obunachilar.size(); ++i) {
                royxat += to_string(i + 1) + ". " + obunachilar[i].ism +
                          " (" + obunachilar[i].username + ") — ID: " + to_string(obunachilar[i].chat_id) + "\n";
            }
            menyuYuborish(chatId, royxat);
            return;
        }

        if (is_admin && (matn == "🛡 Foydalanuvchilar" || matn == "/users")) {
            if (foydalanuvchilar.empty()) {
                menyuYuborish(chatId, "Ro'yxatdan o'tgan foydalanuvchilar yo'q.");
                return;
            }
            string royxat = "🛡 Ro'yxatdan o'tganlar (" + to_string(foydalanuvchilar.size()) + " ta):\n\n";
            for (size_t i = 0; i < foydalanuvchilar.size(); ++i) {
                royxat += to_string(i + 1) + ". Login: " + foydalanuvchilar[i].login +
                          " | " + foydalanuvchilar[i].ism + " (" + foydalanuvchilar[i].username + ")\n";
            }
            menyuYuborish(chatId, royxat);
            return;
        }

        if (is_admin && matn == "📢 Xabar yuborish") {
            holat.qadam = Qadam::ADMIN_BROADCAST;
            bot.getApi().sendMessage(chatId, "Barcha obunachilarga yuboriladigan xabar matnini yozing:", nullptr, nullptr, bekor_qilish_klaviaturasi());
            return;
        }

        if (is_admin && matn == "🗑 Akkauntni o'chirish") {
            holat.qadam = Qadam::ADMIN_DELETE_USER;
            bot.getApi().sendMessage(chatId, "O'chirmoqchi bo'lgan foydalanuvchi loginini kiriting:", nullptr, nullptr, bekor_qilish_klaviaturasi());
            return;
        }

        // ================= BOSQICHMA-BOSQICH JARAYONLAR =================
        try {
            // --- RO'YXATDAN O'TISH ---
            if (holat.qadam == Qadam::REG_LOGIN) {
                if (matn.find('|') != string::npos || matn.find(' ') != string::npos) {
                    throw runtime_error("Loginda bo'sh joy yoki '|' belgisi bo'lmasligi kerak!");
                }
                if (topish(foydalanuvchilar, matn) != -1) {
                    throw runtime_error("Bu login band! Boshqa login tanlang.");
                }
                holat.login = matn;
                holat.qadam = Qadam::REG_PAROL;
                bot.getApi().sendMessage(chatId, "Parol kiriting (kamida 8 belgi, 1 ta KATTA harf va 1 ta RAQAM):", nullptr, nullptr, bekor_qilish_klaviaturasi());
            }
            else if (holat.qadam == Qadam::REG_PAROL) {
                validate_password_strength(matn);
                holat.parol = matn;
                holat.qadam = Qadam::REG_MAXFIY_SOZ;
                bot.getApi().sendMessage(chatId, "Maxfiy so'z kiriting (parolni tiklash uchun):", nullptr, nullptr, bekor_qilish_klaviaturasi());
            }
            else if (holat.qadam == Qadam::REG_MAXFIY_SOZ) {
                string salt = generate_salt();
                string p_hash = sha256_hash(holat.parol, salt);
                string m_hash = sha256_hash(matn, salt);
                string toza_ism = ism.empty() ? "Noma'lum" : ism;
                string toza_user = username.empty() ? "yo'q" : "@" + username;

                foydalanuvchilar.push_back({chatId, toza_ism, toza_user, holat.login, salt, p_hash, m_hash});
                foydalanuvchilarni_saqlash(foydalanuvchilar);
                audit_log("REGISTER SUCCESS: Login=" + holat.login + " ID=" + to_string(chatId));

                holat = VaqtinchalikMalumot{};
                menyuYuborish(chatId, "✅ Ro'yxatdan o'tish muvaffaqiyatli yakunlandi (SHA-256 bilan himoyalandi). Endi kirishingiz mumkin.");
            }

            // --- KIRISH + BRUTE-FORCE + 2FA ---
            else if (holat.qadam == Qadam::LOGIN_LOGIN) {
                holat.login = matn;
                holat.qadam = Qadam::LOGIN_PAROL;
                bot.getApi().sendMessage(chatId, "Parolingizni kiriting:", nullptr, nullptr, bekor_qilish_klaviaturasi());
            }
            else if (holat.qadam == Qadam::LOGIN_PAROL) {
                time_t hozir = time(nullptr);
                auto& himoya = login_himoya[holat.login];

                if (himoya.blok_tugash_vaqti > hozir) {
                    long qolgan = static_cast<long>(himoya.blok_tugash_vaqti - hozir);
                    throw runtime_error("Akkaunt vaqtincha bloklangan! " + to_string(qolgan) + " soniyadan keyin urinib ko'ring.");
                }

                int idx = topish(foydalanuvchilar, holat.login);
                bool togri = false;
                if (idx != -1) {
                    string tekshiruv_hash = sha256_hash(matn, foydalanuvchilar[idx].salt);
                    if (tekshiruv_hash == foydalanuvchilar[idx].parol_hash) {
                        togri = true;
                    }
                }

                if (!togri) {
                    himoya.xato_urinishlar++;
                    audit_log("LOGIN FAILED (" + to_string(himoya.xato_urinishlar) + "/3): Login=" + holat.login + " ID=" + to_string(chatId));
                    if (himoya.xato_urinishlar >= 3) {
                        himoya.blok_tugash_vaqti = hozir + 60;
                        himoya.xato_urinishlar = 0;
                        audit_log("BRUTE-FORCE BLOCK (60s): Login=" + holat.login);
                        throw runtime_error("3 marta xato parol! Xavfsizlik uchun akkaunt 60 soniyaga bloklandi.");
                    }
                    throw runtime_error("Login yoki parol xato! Qolgan urinishlar: " + to_string(3 - himoya.xato_urinishlar));
                }

                // Parol to'g'ri -> 2FA OTP yuborish
                himoya.xato_urinishlar = 0;
                holat.otp_kod = generate_otp();
                holat.qadam = Qadam::LOGIN_2FA;

                bot.getApi().sendMessage(chatId,
                    "🔐 Ikki bosqichli tasdiqlash (2FA):\nTasdiqlash kodingiz: " + holat.otp_kod +
                    "\n\nTizimga kirishni yakunlash uchun ushbu 6 xonali kodni yuboring:",
                    nullptr, nullptr, bekor_qilish_klaviaturasi());
            }
            else if (holat.qadam == Qadam::LOGIN_2FA) {
                if (matn != holat.otp_kod) {
                    audit_log("2FA FAILED: Login=" + holat.login + " ID=" + to_string(chatId));
                    throw runtime_error("Tasdiqlash kodi noto'g'ri! Kirish bekor qilindi.");
                }
                faol_sessiya[chatId] = holat.login;
                audit_log("LOGIN + 2FA SUCCESS: Login=" + holat.login + " ID=" + to_string(chatId));
                string kirgan_login = holat.login;
                holat = VaqtinchalikMalumot{};
                menyuYuborish(chatId, "✅ Xush kelibsiz, " + kirgan_login + "! Tizimga muvaffaqiyatli kirdingiz.");
            }

            // --- PAROLNI TIKLASH ---
            else if (holat.qadam == Qadam::FORGOT_LOGIN) {
                if (topish(foydalanuvchilar, matn) == -1) {
                    throw runtime_error("Bunday login topilmadi!");
                }
                holat.login = matn;
                holat.qadam = Qadam::FORGOT_MAXFIY_SOZ;
                bot.getApi().sendMessage(chatId, "Ro'yxatdan o'tishda kiritgan maxfiy so'zingizni yozing:", nullptr, nullptr, bekor_qilish_klaviaturasi());
            }
            else if (holat.qadam == Qadam::FORGOT_MAXFIY_SOZ) {
                int idx = topish(foydalanuvchilar, holat.login);
                string m_hash = sha256_hash(matn, foydalanuvchilar[idx].salt);
                if (m_hash != foydalanuvchilar[idx].maxfiy_soz_hash) {
                    audit_log("RECOVERY FAILED: Login=" + holat.login + " ID=" + to_string(chatId));
                    throw runtime_error("Maxfiy so'z noto'g'ri!");
                }
                holat.qadam = Qadam::FORGOT_YANGI_PAROL;
                bot.getApi().sendMessage(chatId, "Yangi parol kiriting (kamida 8 belgi, 1 ta KATTA harf va 1 ta RAQAM):", nullptr, nullptr, bekor_qilish_klaviaturasi());
            }
            else if (holat.qadam == Qadam::FORGOT_YANGI_PAROL) {
                validate_password_strength(matn);
                int idx = topish(foydalanuvchilar, holat.login);
                foydalanuvchilar[idx].parol_hash = sha256_hash(matn, foydalanuvchilar[idx].salt);
                foydalanuvchilarni_saqlash(foydalanuvchilar);
                audit_log("PASSWORD RESET SUCCESS: Login=" + holat.login + " ID=" + to_string(chatId));

                holat = VaqtinchalikMalumot{};
                menyuYuborish(chatId, "✅ Parol muvaffaqiyatli yangilandi! Endi yangi parol bilan kirishingiz mumkin.");
            }

            // --- ADMIN: BROADCAST ---
            else if (is_admin && holat.qadam == Qadam::ADMIN_BROADCAST) {
                int yuborildi = 0;
                for (const auto& o : obunachilar) {
                    try {
                        bot.getApi().sendMessage(o.chat_id, "📢 Admin xabari:\n\n" + matn);
                        yuborildi++;
                    } catch (...) {}
                }
                audit_log("ADMIN BROADCAST: " + to_string(yuborildi) + " ta obunachiga yuborildi.");
                holat = VaqtinchalikMalumot{};
                menyuYuborish(chatId, "✅ Xabar " + to_string(yuborildi) + " ta obunachiga yetkazildi.");
            }

            // --- ADMIN: AKKAUNTNI O'CHIRISH ---
            else if (is_admin && holat.qadam == Qadam::ADMIN_DELETE_USER) {
                int idx = topish(foydalanuvchilar, matn);
                if (idx == -1) {
                    throw runtime_error("Bunday login topilmadi!");
                }
                foydalanuvchilar.erase(foydalanuvchilar.begin() + idx);
                foydalanuvchilarni_saqlash(foydalanuvchilar);
                audit_log("ADMIN DELETED USER: Login=" + matn);
                holat = VaqtinchalikMalumot{};
                menyuYuborish(chatId, "🗑 '" + matn + "' akkaunti bazadan o'chirildi.");
            }

            else {
                menyuYuborish(chatId, "Iltimos, quyidagi tugmalardan birini tanlang:");
            }
        }
        catch (const exception& e) {
            holat = VaqtinchalikMalumot{};
            menyuYuborish(chatId, string("❌ Xato: ") + e.what());
        }
    });

    // Serverni ishga tushirish va internet uzilganda avtomatik qayta ulanish
    while (true) {
        try {
            audit_log("SERVER START: @" + bot.getApi().getMe()->username);
            TgBot::TgLongPoll longPoll(bot);
            while (true) {
                longPoll.start();
            }
        } catch (const exception& e) {
            cerr << "[Tarmoq xatosi] " << e.what() << " — 5 soniyadan so'ng qayta ulaniladi..." << endl;
            this_thread::sleep_for(chrono::seconds(5));
        }
    }

    return 0;
}