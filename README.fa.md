# cleanenv

[English](README.md) | **فارسی**

**تمیزکننده داینامیک محیط VPN برای دبیان و لینوکس** - نوشته‌شده با Go خالص و بدون وابستگی خارجی.

## معرفی
`cleanenv` کشور واقعی خروجی VPN/پروکسی شما را بررسی می‌کند و تنظیمات محیطی دبیان/لینوکس را با آن هماهنگ می‌کند - برای **هر کشور** و **هر سایتی** (محدود به یک سرویس خاص نیست).

## امکانات
- **تشخیص دو‌منبعی و موازی کشور خروجی** (`ipwho.is` و `ipinfo.io`) و شناسایی `split-tunnel`.
- **محافظ خروج ایران (Exit Guard)**: اگر خروجی `IR` باشد یا دو منبع اختلاف داشته باشند، `sync` متوقف می‌شود (برای نادیده گرفتن: `--force`).
- **بررسی نشت DNS و IPv6**: مسیر `nameserver`های `/etc/resolv.conf` (همراه با تشخیص local stub resolver) و روت پیش‌فرض IPv6 را نسبت به اینترفیس‌های تونل چک می‌کند.
- **همگام‌سازی خودکار Timezone و `LC_TIME`**: منطقه زمانی سیستم (`timedatectl`) و `LC_TIME` در `~/.config/plasma-localerc` (زیر سکشن `[Formats]`) را پس از اعتبارسنجی با کشور واقعی VPN هماهنگ می‌کند.
- **ذخیره اتمیک Snapshot و Rollback**: تنظیمات اولیه فقط یک‌بار به‌صورت اتمیک در `~/.config/cleanenv/snapshot.json` ذخیره می‌شود (در صورت خطا، `sync` متوقف می‌شود) و با `rollback` امن برمی‌گردد.
- **باز کردن مرورگر با پروفایل ایزوله**: مرورگر (`firefox`، `google-chrome`، `chromium` یا `brave-browser`) را با پروفایل مجزا برای هر کشور، `TZ`/`LANG`/`LC_TIME` تمیز، اعتبارسنجی URL (`http`/`https`) و تنظیمات ضدنشت WebRTC/Geolocation باز می‌کند.
- **گزارش عیب‌یابی امن (`report`) و خلاصه نهایی**: IP خروجی، اطلاعات پروکسی و آدرس DNS را ماسک می‌کند و در پایان `check`، `report` و `sync` وضعیت نهایی را با `[OK]` / `[WARN]` نشان می‌دهد.

## نحوه استفاده
```bash
# بررسی VPN، کشور خروجی، نشت DNS/IPv6، Timezone و LC_TIME
./cleanenv check

# ذخیره snapshot و همگام‌سازی Timezone و LC_TIME با کشور فعلی VPN
./cleanenv sync

# همگام‌سازی + باز کردن مستقیم هر سایتی در پروفایل تمیز مرورگر
./cleanenv sync --url https://example.com

# فقط باز کردن مرورگر با پروفایل ایزوله (بدون تغییر تنظیمات سیستم)
./cleanenv launch https://example.com

# برگرداندن Timezone و LC_TIME به حالت اولیه
./cleanenv rollback

# چاپ گزارش عیب‌یابی امن (ماسک کردن IP، اطلاعات پروکسی و DNS)
./cleanenv report
```

## بیلد از سورس
پیش‌نیاز: Go 1.19 به بالا (فقط کتابخانه استاندارد، بدون وابستگی خارجی).

```bash
go vet ./...
go build -trimpath -ldflags="-s -w" -o cleanenv .
```

> **نکته (دبیان):** اگر متغیر `GOROOT` روی `/usr/local/go` بود ولی گو از طریق `apt install golang-go` در `/usr/lib/go` نصب شده است، قبل از دستور بالا `GOROOT=/usr/lib/go` بگذارید.

## لایسنس
منتشرشده تحت لایسنس [`MITNC-1.0`](LICENSE) (`LicenseRef-MITNC-1.0`) - مجوز آزاد شبیه MIT برای همه به‌جز Anthropic, PBC.
