# Ratchet & Clank BCES00301: project state, 2026-12-14

*English first, then Arabic (العربية) below.*

## English

### What this is
A work-in-progress static recompilation of a PS3 game (Ratchet & Clank, BCES00301) to a native Windows D3D12 exe ("rc1"), using
ps3recomp-based tooling and the tools in this repository. This folder is the state of the work on 2026-12-14 so that someone else can continue it.
Read `HANDOFF.md` for how to continue and `STATUS.md` for the numbers. There is no completion percentage:
function-map coverage is not the share of the game that is playable.

### Legal and safety
* No game data is here: no EBOOT/ELF, assets, movies, audio, saves. You need your own legally dumped copy of the game.
* `rc1.exe` and the shader cache are **deliberately excluded**: they are built from game code. You must rebuild them from your own game copy with the pipeline.
  **Known gap:** the exact rebuild steps are not in this repo yet; they are not invented here.
* No GPL or RPCS3 code. RPCS3 is only an outside reference you run and compare against.
* Side copies, backups, SHA-256 checks, originals never touched, no skipping draws to hide bugs.

### What is done
* **Pass 9 (2026-12-14 15:38):** 26964 functions, 26624 green (98.74%), 337 interior labels, 3 yellow, 0 red, 0 regressions.
* **Pass 10 (draft, not reviewed):** new rule P13_ILL0 (an all-zero word is an illegal instruction on PowerPC). Files are in `pass10_p13/`.
  Unit tests 12/12. The run at 16:11 gained 2 rows. Audit: 1527 compared, 1527 identical, 0 changed.
* **Measured performance (from logs):** menu about 81 FPS; in stage 31-37 FPS at 823-1380 draws per frame; one sample at 44.24 FPS (22.61 ms average frame).

### What remains, in order
1. **Water** inside/under the ship renders wrong. Next: capture one frame of rc1 and one of RPCS3 at the same spot and compare draw by draw.
2. **Performance is below target.** One game thread is at 100% of a core while the GPU is at 36%. Profile that thread first; change nothing before the top-function list exists.
3. **SPU code is still interpreted.** Static SPU recompilation has not started.
4. **Audio is unverified.** cellAudio reports READY, but nobody has measured real sound output.
5. **Movies are low resolution.** AI upscaling is planned (Real-ESRGAN ncnn, BSD-3); nothing is installed.
6. **Prove the 3 yellow functions** (0x005B0BD8, 0x005B1754, 0x0062BE94) match the original behaviour.

### Animation issues reported by the owner, not yet measured or diagnosed
The owner has reported animation problems in rc1. They have **not been measured or diagnosed**: no captures, no numbers, no cause. The first step is to
get the exact symptom list from the owner (see `HANDOFF.md`, item 7).

### Files in this folder
* `HANDOFF.md`: how to continue, item by item, with safety rules.
* `STATUS.md`: the function-map numbers and measurements.
* `pass10_p13/`: draft pass 10 rule, tests, runner, console output.

---

## العربية

### ما هذا المشروع
هذا عمل قيد التنفيذ لتحويل لعبة PS3 (Ratchet & Clank برقم BCES00301) بالترجمة الساكنة إلى برنامج Windows أصلي يعمل بـ D3D12 ويسمى "rc1"،
باستخدام أدوات مبنية على ps3recomp وأدوات هذا المستودع. هذا المجلد يوثق حالة العمل بتاريخ 2026-12-14 ليتمكن شخص آخر من المتابعة.
اقرأ `HANDOFF.md` لمعرفة كيف تكمل العمل، و`STATUS.md` للأرقام. لا توجد نسبة إنجاز على سبيل القصد:
نسبة تغطية الدوال ليست نسبة ما يمكن لعبه من اللعبة.

### الجانب القانوني والسلامة
* لا توجد هنا أي ملفات للعبة: لا EBOOT ولا ELF ولا موارد ولا مقاطع فيديو ولا صوت ولا ملفات حفظ. تحتاج إلى نسختك الخاصة المستخرجة بطريقة قانونية.
* الملف `rc1.exe` وذاكرة الـ shader المؤقتة **مستبعدان عمدًا**، لأنهما مبنيان من كود اللعبة. عليك إعادة بنائهما من نسختك الخاصة من اللعبة بواسطة خط المعالجة.
  **ثغرة معروفة:** خطوات إعادة البناء الدقيقة غير موجودة في هذا المستودع بعد، ولم نخترع أوامر لها.
* لا يوجد أي كود GPL ولا كود من RPCS3. برنامج RPCS3 مجرد مرجع خارجي تشغله وتقارن به.
* نعمل على نسخ جانبية، مع نسخ احتياطية وفحص SHA-256، ولا نلمس الملفات الأصلية أبدًا، ولا نتجاوز أوامر الرسم لإخفاء الأخطاء.

### ما أُنجز
* **المرور 9 (2026-12-14 الساعة 15:38 بتوقيت الكويت):** 26964 دالة، منها 26624 خضراء (98.74%)، و337 علامة داخلية، و3 صفراء، و0 حمراء، و0 تراجعات.
* **المرور 10 (مسودة لم تُراجَع):** قاعدة جديدة اسمها P13_ILL0 (الكلمة التي كل بتاتها أصفار تعليمة غير شرعية في PowerPC). الملفات في المجلد `pass10_p13/`.
  اختبارات الوحدة نجحت 12 من 12. التشغيل الذي تم الساعة 16:11 كسب صفين. المراجعة: قورن 1527 صفًا وتطابق 1527 وتغير 0.
* **الأداء المقيس (من السجلات):** القائمة حوالي 81 إطارًا في الثانية؛ داخل المرحلة من 31 إلى 37 إطارًا في الثانية مع 823 إلى 1380 أمر رسم في الإطار؛ وعينة واحدة بلغت 44.24 إطارًا في الثانية (متوسط الإطار 22.61 ملي ثانية).

### ما تبقى بالترتيب
1. **الماء** داخل السفينة وتحتها يظهر بشكل خاطئ. الخطوة التالية: التقط إطارًا واحدًا من rc1 وإطارًا من RPCS3 في المكان نفسه وقارن أوامر الرسم واحدًا واحدًا.
2. **الأداء أقل من المطلوب.** خيط واحد في اللعبة يعمل بنسبة 100% من نواة، بينما كرت الرسوميات عند 36%. حلل هذا الخيط أولًا، ولا تغير شيئًا قبل أن تكتب قائمة أكثر الدوال استهلاكًا للوقت.
3. **كود SPU ما زال يُنفَّذ بالتفسير.** لم تبدأ الترجمة الساكنة لـ SPU.
4. **الصوت غير مؤكد.** الواجهة cellAudio تعلن أنها جاهزة، لكن لم يقس أحد خروج صوت فعلي.
5. **الفيديوهات منخفضة الدقة.** مخطط لها تكبير بالذكاء الاصطناعي (Real-ESRGAN ncnn برخصة BSD-3) ولم يُثبَّت شيء بعد.
6. **إثبات الدوال الصفراء الثلاث** (0x005B0BD8 و0x005B1754 و0x0062BE94) بأنها تطابق السلوك الأصلي.

### مشاكل الحركة (animation) التي أبلغ عنها المالك ولم تُقَس ولم تُشخَّص بعد
أبلغ المالك عن مشاكل في الحركة داخل rc1. هذه المشاكل **لم تُقَس ولم تُشخَّص**: لا توجد لقطات ولا أرقام ولا سبب معروف. الخطوة الأولى هي الحصول من المالك على قائمة الأعراض بدقة
(انظر `HANDOFF.md`، البند 7).

### ملفات هذا المجلد
* `HANDOFF.md`: كيف تكمل العمل بندًا بندًا مع قواعد السلامة (بالإنجليزية).
* `STATUS.md`: أرقام خريطة الدوال والقياسات (بالإنجليزية).
* `pass10_p13/`: مسودة قاعدة المرور 10 واختباراتها والمشغّل ومخرجات التشغيل.
