<div dir="rtl">

# cleanenv

[English](README.md) | **فارسی**

یک ابزار CLI سبک که محیط دبیان/لینوکس را با کشور خروجی VPN هماهنگ نگه می‌دارد.

## معرفی
ابزار `cleanenv` کشور واقعی خروجی VPN/پروکسی شما را بررسی می‌کند و تنظیمات محیطی دبیان/لینوکس را با آن هماهنگ می‌کند - برای **هر کشور** و **هر سایتی** (محدود به یک سرویس خاص نیست).

## امکانات
- **تشخیص دو‌منبعی و موازی کشور خروجی** (`ipwho.is` و `ipinfo.io`) و شناسایی `split-tunnel`.
- **محافظ خروج ایران (Exit Guard)**: اگر خروجی `IR` باشد یا دو منبع اختلاف داشته باشند، `sync` متوقف می‌شود (برای نادیده گرفتن: `--force`).
- **بررسی نشت DNS و IPv6**: مسیر `nameserver`های `/etc/resolv.conf` (همراه با تشخیص local stub resolver) و روت پیش‌فرض IPv6 را نسبت به اینترفیس‌های تونل چک می‌کند.
- **همگام‌سازی خودکار Timezone و `LC_TIME`**: منطقه زمانی سیستم (`timedatectl`) و `LC_TIME` در `~/.config/plasma-localerc` (زیر سکشن `[Formats]`) را پس از اعتبارسنجی با کشور واقعی VPN هماهنگ می‌کند.
- **ذخیره اتمیک Snapshot و Rollback**: تنظیمات اولیه فقط یک‌بار به‌صورت اتمیک در `~/.config/cleanenv/snapshot.json` ذخیره می‌شود (در صورت خطا، `sync` متوقف می‌شود) و با `rollback` امن برمی‌گردد.
- **باز کردن مرورگر با پروفایل ایزوله**: مرورگر (`firefox`، `google-chrome`، `chromium` یا `brave-browser`) را با پروفایل مجزا برای هر کشور، `TZ`/`LANG`/`LC_TIME` تمیز، اعتبارسنجی URL (`http`/`https`) و تنظیمات ضدنشت WebRTC/Geolocation باز می‌کند.
- **گزارش عیب‌یابی امن (`report`) و خلاصه نهایی**: IP خروجی و DNS را ماسک می‌کند؛ اطلاعات ورود پروکسی، نام میزبان، مسیر و پارامترهای URL و جزئیات خام خطاهای جغرافیایی را حذف می‌کند و در پایان `check`، `report` و `sync` وضعیت نهایی را با `[OK]` / `[WARN]` نشان می‌دهد.

> **محدودیت:** بررسی DNS و IPv6 بر اساس مسیریابی محلی است، نه آزمون واقعی نشت از ابتدا تا انتها یا تضمین ناشناس‌ماندن. خطای بررسی مسیر، resolver محلی با مسیر نامشخص و نتایج ناقص جغرافیایی به‌عنوان هشدار گزارش می‌شوند.

## نحوه استفاده

بررسی VPN، کشور خروجی، نشت DNS/IPv6، Timezone و `LC_TIME`:

</div>

<div dir="ltr">

```bash
./cleanenv check
```

</div>

<div dir="rtl">

ذخیره snapshot و همگام‌سازی Timezone و `LC_TIME` با کشور فعلی VPN:

</div>

<div dir="ltr">

```bash
./cleanenv sync
```

</div>

<div dir="rtl">

همگام‌سازی و باز کردن مستقیم هر سایتی در پروفایل تمیز مرورگر:

</div>

<div dir="ltr">

```bash
./cleanenv sync --url https://example.com
```

</div>

<div dir="rtl">

فقط باز کردن مرورگر با پروفایل ایزوله (بدون تغییر تنظیمات سیستم):

</div>

<div dir="ltr">

```bash
./cleanenv launch https://example.com
```

</div>

<div dir="rtl">

برگرداندن Timezone و `LC_TIME` به حالت اولیه:

</div>

<div dir="ltr">

```bash
./cleanenv rollback
```

</div>

<div dir="rtl">

چاپ گزارش عیب‌یابی امن (ماسک کردن IP، اطلاعات پروکسی و DNS):

</div>

<div dir="ltr">

```bash
./cleanenv report
```

</div>

<div dir="rtl">

## بیلد از سورس
پیش‌نیاز: Go 1.19 به بالا (فقط کتابخانه استاندارد، بدون وابستگی خارجی).

</div>

<div dir="ltr">

```bash
go test ./...
go vet ./...
go build -trimpath -ldflags="-s -w" -o cleanenv .
```

</div>

<div dir="rtl">

> **نکته (دبیان):** اگر متغیر `GOROOT` روی `/usr/local/go` بود ولی گو از طریق `apt install golang-go` در `/usr/lib/go` نصب شده است، قبل از دستور بالا `GOROOT=/usr/lib/go` بگذارید.

## لایسنس
منتشرشده تحت لایسنس [`MITNC-1.0`](LICENSE) (`LicenseRef-MITNC-1.0`) - مجوز آزاد شبیه MIT برای همه به‌جز Anthropic, PBC.

</div>
