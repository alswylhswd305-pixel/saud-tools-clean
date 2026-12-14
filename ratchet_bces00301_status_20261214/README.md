# Ratchet & Clank BCES00301: project state, 2026-12-14

*English first, then Arabic (العربية) below.*

## English

### What this is
A work-in-progress static recompilation of a PS3 game (Ratchet & Clank, BCES00301) to a native Windows D3D12 exe ("rc1"), using
ps3recomp-based tooling and the tools in this repository. This folder is the state of the work on 2026-12-14 so that someone else can continue it.
Read `HANDOFF.md` for how to continue, `STATUS.md` for the numbers and `BUILD_RC1.md` for how rc1 was built. There is no completion percentage:
function-map coverage is not the share of the game that is playable.

### Legal and safety
* No game data is here: no EBOOT/ELF, assets, movies, audio, saves, lifted game code. You need your own legally dumped copy of the game.
* `rc1.exe`, every object file and the shader cache are **deliberately excluded**: they are built from game code. The author's build scripts and the real recipe are published (`BUILD_RC1.md`, `rc1_build/`), with an honest list of gaps; the rebuild has not been reproduced from this repo alone.
* No GPL or RPCS3 code. RPCS3 is only an outside reference you run and compare against. Three runtime files are modified copies of MIT-licensed ps3recomp files and keep that licence (`rc1_build/runtime_layer/THIRD_PARTY_NOTICE.md`).
* Side copies, backups, SHA-256 checks, originals never touched, no skipping draws to hide bugs.
* Private working chats are not published; the plan and results are summarised in `HANDOFF.md` and `STATUS.md`.

### What is done
* **Pass 10 (final, 2026-12-14 16:27):** 26964 functions, **26626 green (98.75%)**, 337 interior labels, **1 yellow**, 0 red, 0 regressions. Proven rows 1532 to 1534.
  New rule P13_ILL0 (an all-zero word is an illegal instruction on PowerPC). Independent verify ok; P13 tests 12/12; Forge self-tests 26/26.
  **Two rows are "green pending the owner's review", not final:** 0x005B0BD8 and its dependent 0x005B1754. 0x0062BE94 stays yellow.
* **Passes 8 to 10 are now in this repo:** rules, runners, tests and reports (`pass08_to_pass12/`, `pass10_p13/`). The tests run without a game: 204 ran, 0 failed, 6 skipped.
* **Function maps** (sanitized, review-only) for passes 9 and 10 are in `maps/`.
* **How rc1 was built** (toolchain, stages, commands, the `SAUD_NO_WATER` water switch, run-time environment): `BUILD_RC1.md`.
* **Measured performance (from logs):** menu about 81 FPS; in stage 31-37 FPS at 823-1380 draws per frame; one sample at 44.24 FPS (22.61 ms average frame).

### What remains, in order
1. **Water** inside/under the ship: fix applied in a side build; water gone per Saud's play test at 16:57; slight residual glow remains; not yet verified against RPCS3. Next: compare the side build with RPCS3 at the same spot.
2. **Performance is below target.** One game thread is at 100% of a core while the GPU is at 36%. Profile that thread first; change nothing before the top-function list exists.
3. **SPU code is still interpreted.** Static SPU recompilation has not started.
4. **Audio is unverified.** cellAudio reports READY, but nobody has measured real sound output.
5. **Movies are low resolution.** AI upscaling is planned (Real-ESRGAN ncnn, BSD-3); nothing is installed.
6. **Review the two green-pending rows and keep 0x0062BE94 honest** (it probably stays yellow in a static proof).

### Animation issues reported by the owner, not yet measured or diagnosed
The owner has reported animation problems in rc1. They have **not been measured or diagnosed**: no captures, no numbers, no cause. The first step is to
get the exact symptom list from the owner (see `HANDOFF.md`, item 7).

### Findings of 2026-12-14 16:47
A summary of the latest analysis (water, audio, movies, performance, SPU plan) is in `CLAUDE_FINDINGS_20261214_1647.md`; the water patch script and the two fix diffs are in `proposed_20261214/`. Audio, movies, performance and SPU are **proposed, not applied, not tested**. Water: fix applied in a side build; water gone per Saud's play test at 16:57; slight residual glow remains; not yet verified against RPCS3. A progress clip with English narration is in `video/`.

### Known gaps
See `HANDOFF.md` section 9 and `BUILD_RC1.md` section 8: lifted code, objects and two runtime files are not published; the AutoConverter package, the `sfauto` sources and the toolchain versions are now in `rc1_build/`; no save file; no target FPS; no measurements for audio, SPU, movies or animation.

### Files in this folder
* `HANDOFF.md`: how to continue, item by item, with safety rules.
* `STATUS.md`: the function-map numbers and measurements.
* `BUILD_RC1.md`: how rc1 was built, and what is missing.
* `pass08_to_pass12/`: the proof engine for passes 8-9 (and the base of pass 10), tests, reports.
* `pass10_p13/`: pass 10 rule, tests, runner, final reports and verification scripts.
* `maps/`: the sanitized function maps (passes 9 and 10).
* `rc1_build/`: the author's build scripts and small sources, plus `autoconv/` (AutoConverter package), `sfauto/` (fix sources) and `TOOLCHAIN_VERSIONS.md`.
* `CLAUDE_FINDINGS_20261214_1647.md`: findings of 16:47 (water: side-build fix, see above; other items proposed, not applied, not tested).
* `proposed_20261214/`: the patch script and the two diffs of the water fix (side build).
* `screenshots/water_fix_20261214/`: before/after screenshots of the water fix from automated side-build runs (not yet compared with RPCS3).
* `video/`: progress clip with English narration.

---

## العربية

### ما هذا المشروع
هذا عمل قيد التنفيذ لتحويل لعبة PS3 (Ratchet & Clank برقم BCES00301) بالترجمة الساكنة إلى برنامج Windows أصلي يعمل بـ D3D12 ويسمى "rc1"،
باستخدام أدوات مبنية على ps3recomp وأدوات هذا المستودع. هذا المجلد يوثق حالة العمل بتاريخ 2026-12-14 ليتمكن شخص آخر من المتابعة.
اقرأ `HANDOFF.md` لمعرفة كيف تكمل العمل، و`STATUS.md` للأرقام، و`BUILD_RC1.md` لمعرفة كيف بُني rc1. لا توجد نسبة إنجاز على سبيل القصد:
نسبة تغطية الدوال ليست نسبة ما يمكن لعبه من اللعبة.

### الجانب القانوني والسلامة
* لا توجد هنا أي ملفات للعبة: لا EBOOT ولا ELF ولا موارد ولا مقاطع فيديو ولا صوت ولا ملفات حفظ ولا كود اللعبة المترجم. تحتاج إلى نسختك الخاصة المستخرجة بطريقة قانونية.
* الملف `rc1.exe` وكل ملفات الكائنات (object) وذاكرة الـ shader المؤقتة **مستبعدة عمدًا**، لأنها مبنية من كود اللعبة. سكربتات البناء الحقيقية ووصفة البناء منشورة (`BUILD_RC1.md` و`rc1_build/`) مع قائمة صريحة بالثغرات؛ ولم تُعد إعادة البناء من هذا المستودع وحده.
* لا يوجد أي كود GPL ولا كود من RPCS3. برنامج RPCS3 مجرد مرجع خارجي تشغله وتقارن به. ثلاثة ملفات في طبقة التشغيل هي نسخ معدلة من ملفات ps3recomp برخصة MIT وتبقى بتلك الرخصة (`rc1_build/runtime_layer/THIRD_PARTY_NOTICE.md`).
* نعمل على نسخ جانبية، مع نسخ احتياطية وفحص SHA-256، ولا نلمس الملفات الأصلية أبدًا، ولا نتجاوز أوامر الرسم لإخفاء الأخطاء.
* المحادثات الخاصة بين المالك والمساعدين لا تُنشر؛ خلاصة الخطة والنتائج موجودة في `HANDOFF.md` و`STATUS.md`.

### ما أُنجز
* **المرور 10 (نهائي، 2026-12-14 الساعة 16:27 بتوقيت الكويت):** 26964 دالة، منها **26626 خضراء (98.75%)**، و337 علامة داخلية، و**صف واحد أصفر**، و0 حمراء، و0 تراجعات. الصفوف المثبتة من 1532 إلى 1534.
  قاعدة جديدة اسمها P13_ILL0 (الكلمة التي كل بتاتها أصفار تعليمة غير شرعية في PowerPC). التحقق المستقل نجح؛ اختبارات P13 نجحت 12 من 12؛ اختبارات Forge نجحت 26 من 26.
  **صفان "أخضران بانتظار مراجعة المالك" وليسا نهائيين:** الدالة 0x005B0BD8 والدالة التابعة لها 0x005B1754. أما 0x0062BE94 فتبقى صفراء.
* **المرورات 8 إلى 10 صارت في هذا المستودع:** القواعد والمشغلات والاختبارات والتقارير (`pass08_to_pass12/` و`pass10_p13/`). الاختبارات تعمل بدون لعبة: شُغّل 204 اختبارات، فشل 0، وتُخطّي 6.
* **خرائط الدوال** (منظفة وللمراجعة فقط) للمرورين 9 و10 في `maps/`.
* **كيف بُني rc1** (الأدوات، المراحل، الأوامر، مفتاح الماء `SAUD_NO_WATER`، متغيرات التشغيل): في `BUILD_RC1.md`.
* **الأداء المقيس (من السجلات):** القائمة حوالي 81 إطارًا في الثانية؛ داخل المرحلة من 31 إلى 37 إطارًا في الثانية مع 823 إلى 1380 أمر رسم في الإطار؛ وعينة واحدة بلغت 44.24 إطارًا في الثانية (متوسط الإطار 22.61 ملي ثانية).

### ما تبقى بالترتيب
1. **الماء** داخل السفينة وتحتها: طُبِّق الإصلاح في نسخة جانبية؛ واختفت مشكلة الماء حسب تجربة سعود في اللعب الساعة 16:57؛ وبقي توهج خفيف؛ ولم تتم المقارنة مع RPCS3 بعد. الخطوة التالية: قارن النسخة الجانبية مع RPCS3 في المكان نفسه.
2. **الأداء أقل من المطلوب.** خيط واحد في اللعبة يعمل بنسبة 100% من نواة، بينما كرت الرسوميات عند 36%. حلل هذا الخيط أولًا، ولا تغير شيئًا قبل أن تكتب قائمة أكثر الدوال استهلاكًا للوقت.
3. **كود SPU ما زال يُنفَّذ بالتفسير.** لم تبدأ الترجمة الساكنة لـ SPU.
4. **الصوت غير مؤكد.** الواجهة cellAudio تعلن أنها جاهزة، لكن لم يقس أحد خروج صوت فعلي.
5. **الفيديوهات منخفضة الدقة.** مخطط لها تكبير بالذكاء الاصطناعي (Real-ESRGAN ncnn برخصة BSD-3) ولم يُثبَّت شيء بعد.
6. **مراجعة الصفين الأخضرين المعلّقين، وإبقاء 0x0062BE94 صادقًا** (على الأرجح يبقى أصفر في الإثبات الساكن).

### مشاكل الحركة (animation) التي أبلغ عنها المالك ولم تُقَس ولم تُشخَّص بعد
أبلغ المالك عن مشاكل في الحركة داخل rc1. هذه المشاكل **لم تُقَس ولم تُشخَّص**: لا توجد لقطات ولا أرقام ولا سبب معروف. الخطوة الأولى هي الحصول من المالك على قائمة الأعراض بدقة
(انظر `HANDOFF.md`، البند 7).

### نتائج التحليل بتاريخ 2026-12-14 الساعة 16:47
ملخص أحدث التحليلات (الماء، والصوت، والفيديو، والأداء، وخطة SPU) موجود في `CLAUDE_FINDINGS_20261214_1647.md`، وسكربت إصلاح الماء وملفّا الفروقات في `proposed_20261214/`. بنود الصوت والفيديو والأداء وSPU **مقترحة ولم تُطبَّق ولم تُختبر**. أما الماء: طُبِّق الإصلاح في نسخة جانبية؛ واختفت مشكلة الماء حسب تجربة سعود في اللعب الساعة 16:57؛ وبقي توهج خفيف؛ ولم تتم المقارنة مع RPCS3 بعد. ويوجد مقطع تقدم بتعليق صوتي إنجليزي في `video/`.

### الثغرات المعروفة
انظر `HANDOFF.md` القسم 9 و`BUILD_RC1.md` القسم 8: كود اللعبة المترجم وملفات الكائنات وملفان من طبقة التشغيل غير منشورة؛ أما حزمة المحوّل الآلي (AutoConverter) ومصادر `sfauto` وإصدارات الأدوات فأصبحت الآن في `rc1_build/`؛ لا يوجد ملف حفظ؛ لا يوجد هدف محدد لعدد الإطارات؛ ولا قياسات للصوت وSPU والفيديوهات والحركة.

### ملفات هذا المجلد
* `HANDOFF.md`: كيف تكمل العمل بندًا بندًا مع قواعد السلامة (بالإنجليزية).
* `STATUS.md`: أرقام خريطة الدوال والقياسات (بالإنجليزية).
* `BUILD_RC1.md`: كيف بُني rc1 وما الناقص (بالإنجليزية).
* `pass08_to_pass12/`: محرك الإثبات للمرورين 8 و9 (وأساس المرور 10) والاختبارات والتقارير.
* `pass10_p13/`: قاعدة المرور 10 واختباراتها والمشغّل والتقارير النهائية وسكربتات التحقق.
* `maps/`: خرائط الدوال المنظفة (المرورين 9 و10).
* `rc1_build/`: سكربتات البناء الخاصة بالمؤلف ومصادر صغيرة.
* `CLAUDE_FINDINGS_20261214_1647.md`: نتائج الساعة 16:47 (الماء: إصلاح في نسخة جانبية كما سبق؛ والبنود الأخرى مقترحة ولم تُطبَّق ولم تُختبر).
* `proposed_20261214/`: سكربت إصلاح الماء وملفّا الفروقات (نسخة جانبية).
* `screenshots/water_fix_20261214/`: لقطات قبل إصلاح الماء وبعده من تشغيلات آلية لنسخة جانبية (لم تتم المقارنة مع RPCS3 بعد).
* `video/`: مقطع التقدم بتعليق صوتي إنجليزي.
