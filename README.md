# SingBox Web — کلاینت تحت وب شبیه v2rayN

یک پنل وب برای مدیریت پروکسی‌ها که روی [`singbox2proxy`](https://github.com/nichind/singbox2proxy) و هسته‌ی **sing-box** ساخته شده است.
بک‌اند FastAPI است و رابط کاربری یک صفحه‌ی HTML تک‌فایل (بدون CDN، بدون build) با پشتیبانی **فارسی/RTL و انگلیسی** و تم تیره/روشن.

## اجرا

```bash
pip install -r requirements.txt
python run.py            # سپس آدرس چاپ‌شده (با #token=…) را در مرورگر باز کنید
# گزینه‌ها: --host 127.0.0.1 --port 8787 --data ./data --open --no-auth
```

یا `start.sh` (لینوکس/مک) و `start.bat` (ویندوز).

**هسته sing-box:** اگر روی سیستم نصب نیست، از *تنظیمات ← نصب خودکار هسته* استفاده کنید (از نصب‌کننده‌ی خود singbox2proxy استفاده می‌شود)، یا مسیر فایل اجرایی را در همان صفحه بدهید، یا `sing-box` را در PATH بگذارید. هسته‌ی ≥ 1.12 توصیه می‌شود (نسخه‌های قدیمی‌تر با فرمت legacy پشتیبانی می‌شوند).

## قابلیت‌ها (در مقایسه با v2rayN)

| v2rayN | اینجا |
|---|---|
| لیست سرورها، گروه‌بندی، جستجو، مرتب‌سازی | ✅ تب‌های گروه (همه / محلی / هر اشتراک)، جستجو، مرتب‌سازی، انتخاب چندگانه، منوی راست‌کلیک، دابل‌کلیک = اتصال |
| افزودن از کلیپ‌بورد / لینک / فایل | ✅ چسباندن لینک‌ها (یا متن base64)، وارد کردن از فایل، تشخیص خودکار کلیپ‌بورد |
| افزودن دستی + ویرایش | ✅ فرم برای VLESS (+Reality)، VMess، Trojan، Shadowsocks، Hysteria2، TUIC، SOCKS، HTTP + ویرایش لینک خام |
| پروتکل‌ها | ✅ هرچه singbox2proxy پارس کند: vmess، vless، ss، trojan، hy2/hysteria، tuic، wireguard، ssh، socks، http، naive |
| اشتراک‌ها (Subscription) | ✅ افزودن/ویرایش/حذف، به‌روزرسانی دستی و خودکار، دریافت از طریق پروکسی، نمایش مصرف/انقضا، حفظ سرور فعال هنگام آپدیت |
| تست تأخیر (Real delay) | ✅ تست واقعی از طریق sing-box (Clash API)، تست TCP سریع، همه/انتخابی، لغو، حذف سرورهای ناموفق |
| تنظیم پروکسی سیستم | ✅ بدون تغییر / تنظیم خودکار / پاک کردن (با بازگردانی هنگام قطع) |
| مسیریابی | ✅ سراسری، عبور LAN، **عبور مستقیم ایران** (`.ir` + geoip/geosite)، مستقیم + قوانین سفارشی (دامنه، پسوند، کلیدواژه، regex، CIDR، پورت، process) با خروجی proxy/direct/block |
| انتخاب خودکار | ✅ حالت «خودکار» (urltest) روی همه یا یک گروه |
| TUN | ✅ (آزمایشی، نیاز به root/Administrator) |
| اجازه LAN | ✅ |
| لاگ زنده | ✅ با فیلتر |
| ترافیک زنده و نمودار | ✅ سرعت آپلود/دانلود، مجموع نشست و کل |
| لیست اتصال‌ها | ✅ مشاهده و بستن |
| QR / اشتراک‌گذاری | ✅ QR، کپی لینک، خروجی txt |
| پشتیبان‌گیری | ✅ دانلود/بازیابی JSON |
| بررسی IP خروجی | ✅ |

## امنیت (مهم)

- به‌صورت پیش‌فرض فقط روی `127.0.0.1` گوش می‌دهد و **همه‌ی APIها نیاز به توکن دارند** (در ترمینال چاپ می‌شود و در `data/config.json` با دسترسی 0600 ذخیره است). بدون توکن، هر صفحه‌ی وبِ دیگری در مرورگر شما می‌توانست به این API درخواست بزند.
- اگر با `--host 0.0.0.0` روی سرور راه دور اجرا می‌کنید، حتماً پشت HTTPS/VPN/فایروال بگذارید. توجه: **«پروکسی سیستم» روی همان دستگاهی اعمال می‌شود که برنامه روی آن اجراست** نه دستگاه مرورگر.
- لینک‌ها و کانفیگ‌ها شامل رمز/UUID هستند؛ پوشه‌ی `data/` را به اشتراک نگذارید.

## ساختار

```
run.py              راه‌انداز
sbweb/links.py      استخراج/ساخت/تبدیل لینک‌ها (روی singbox2proxy.parse_link)
sbweb/configgen.py  ساخت کانفیگ sing-box (inbound، مسیریابی، DNS، Clash API، TUN)
sbweb/core.py       مدیریت پروسه‌ی هسته، لاگ، ترافیک، تست تأخیر، پروکسی سیستم
sbweb/service.py    ایمپورت و اشتراک‌ها
sbweb/app.py        REST + WebSocket
static/index.html   رابط کاربری
tests/              pytest (با یک sing-box جعلی، فقط برای تست لوله‌کشی)
```

## محدودیت‌ها

- اشتراک‌های با فرمت Clash YAML / sing-box JSON پشتیبانی نمی‌شوند؛ فقط لینک‌های اشتراکی (متن ساده یا base64).
- قوانین per-app (به‌جز `process_name`)، سرویس ویندوز و راه‌اندازی خودکار با بوت پیاده نشده‌اند.
- تست خودکار با هسته‌ی واقعی sing-box انجام نشده (فقط با شبیه‌ساز Clash API)؛ در صورت خطا، متن خروجی `sing-box check` در UI نشان داده می‌شود و کانفیگ تولیدی از *لاگ ← نمایش کانفیگ* قابل مشاهده است.

---

## English (short)

A v2rayN-style web UI on top of `singbox2proxy` + sing-box: server list/groups, subscriptions (auto-update), real-delay & TCP tests, system-proxy mode, routing presets (incl. “bypass Iran”) + custom rules, auto (urltest) mode, TUN, live traffic/logs/connections, QR, backup. `pip install -r requirements.txt && python run.py`. Token-protected API; binds to localhost by default.
