# SM-X216B Kernel Analysis & Android NDK Build Workflow

مشروع جاهز يحتوي على GitHub Actions workflow لتحليل كيرنل سامسونج وبناء ملف C كـ executable binary لمعمارية `arm64-v8a` باستخدام Android NDK لجهاز **Samsung Galaxy Tab A9+ 5G (`SM-X216B`)**.

## بيانات الجهاز الافتراضية
- **الموديل:** `SM-X216B`
- **المنطقة (CSC):** `EGY`
- **الإصدار:** `X216BXXSEEZK3/X216BOJMEEZK3/X216BXXSEEZK2/X216BXXSEEZK3` (Android 16 / One UI 8.0 / API 36)

## هيكل المشروع
- `.github/workflows/samsung-kernel-ndk.yml` — الـ Workflow الرئيسي (وظيفة تحليل الكيرنل + وظيفة بناء ملف C عبر Android NDK).
- `scripts/fetch_firmware.sh` — تحميل السوفتوير تلقائياً عبر `samloader-rs` (`--select ap` لتوفير المساحة وفك `boot.img.lz4` فقط دون `super.img`) أو عبر رابط مباشر `url` أو ملف محلي `local`.
- `scripts/analyze_kernel.py` — فك `boot.img` (v0–v4)، استخراج `Image`، قراءة الـ banner ونسخة GKI/KMI، استخراج `ikconfig`، تشغيل `vmlinux-to-elf` و `kallsyms`، فحص إعدادات الحماية (KASLR / KPTI / SELinux / CFI / Knox / RKP / DEFEX)، وتوليد:
  - `analysis/report.md` (يُعرض أيضاً مباشرة في GitHub Actions Summary)
  - `analysis/ikconfig.txt`
  - `analysis/kallsyms.txt`
  - `analysis/vmlinux.elf`
  - `analysis/kernel_info.h` (يُمرر تلقائياً لمرحلة بناء الـ C)
  - `analysis/summary.json`
- `src/main.c` — ملف C تجريبي جاهز يقرأ البيانات المستخرجة من `kernel_info.h` ويعرض معلومات الكيرنل والنظام (استبدله أو عدّله بكودك الخاص).

## طرق التشغيل على GitHub Actions
1. ارفع هذا المجلد إلى مستودع GitHub.
2. افتح تبويب **Actions** ثم اختر **Samsung SM-X216B Kernel Analysis & Android NDK Build**.
3. اضغط **Run workflow** واختر وضع المصدر (`source_mode`):
   - `auto`: يحمّل ملف `AP` للإصدار المحدد مباشرة من سيرفرات سامسونج عبر `samloader-rs` (بدون الحاجة لـ IMEI) ويفك `boot.img` تلقائياً.
   - `url`: مرّر رابطاً مباشراً لملف `boot.img` أو `boot.img.lz4` أو `AP_*.tar.md5` أو `Image` في حقل `manual_url`.
   - `local`: ضع الملف داخل `firmware/boot.img` (أو حدد المسار في `local_file`).
4. بعد انتهاء التشغيل ستجد في **Artifacts**:
   - `sm-x216b-kernel-analysis` (التقرير، `ikconfig.txt`، `kallsyms.txt`، `kernel_info.h`، `summary.json`)
   - `sm-x216b-vmlinux-elf` (ملف `vmlinux.elf` الجاهز للفتح في Ghidra أو IDA)
   - `sm-x216b-ndk-binary-sm_x216b_tool` (الملف التنفيذي `arm64-v8a` نسخة stripped ونسخة unstripped + `SHA256SUMS.txt`)
