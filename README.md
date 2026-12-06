# AI Code Security Gate — DeepSeek Harness plugin

A hook plugin for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) (`dsh`) that scans every file the agent is about to write or edit through the [AI Code Security Gate](https://ai-code-security-gate.onrender.com) — **before it lands on disk**.

| Gate verdict | What happens to the write |
|---|---|
| **PASS** | It proceeds. |
| **WARN** | You are asked (approval prompt) before it proceeds. |
| **FAIL** | It is **blocked**, and the findings are shown to you and the agent so the code can be fixed. |

The gate checks for leaked secrets, SQL/command injection, `eval`/`exec`, unsafe deserialization, and more. It never hides a problem: a blocked write always shows exactly why.

## How it works

The plugin hooks the harness's documented `tools/pre-execute` waterfall (see the [extension cookbook](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/cookbook/extension-cookbook.md)). Before a file-mutating tool runs, the plugin computes the content the file **will** have after the call and sends it to `POST /scan` on the gate:

- `write` — the new content as-is.
- `edit` / `str_replace_editor` — the current file from disk with the replacement applied in memory.
- `apply_patch` — the patch applied in memory (multi-file patches are sent as **one** scan call).

A secret in the code, a SQL injection, or an `eval` therefore never reaches your repository — the agent is stopped at the exact moment it tries to write it.

## Install

Requires DeepSeek Harness (`dsh`) and Node.js ≥ 20.

**From npm** (once published):

```sh
dsh plugin --profile web add deepseek-harness-gate
```

**From GitHub** (works right now — no npm publish needed):

```sh
dsh plugin --profile web add github:mohedwa1234-rgb/deepseek-harness-gate
```

**From the Web UI:** Settings → Plugins → Install bundle, then enter `deepseek-harness-gate` or `github:mohedwa1234-rgb/deepseek-harness-gate`.

**From a local clone:**

```sh
git clone https://github.com/mohedwa1234-rgb/deepseek-harness-gate.git
dsh plugin --profile web add ./deepseek-harness-gate
```

Replace `web` with your profile name if you use another one (`headless`, `desktop`, …). Restart `dsh` after installing. Verify it composed:

```sh
dsh --profile web --dump-config | grep -A 5 "ai-code-security-gate"
```

## Configure — your gate API key

The plugin ships with an **empty** key on purpose: your key is yours, it is never in this repo. Add it to your profile's patch file at `~/.dsh/profiles/<profile>/cordis.patch.yml`:

```yaml
- id: gate
  name: deepseek-harness-gate
  config:
    apiKey: sk-gate-...        # your key — required
    gateUrl: https://ai-code-security-gate.onrender.com   # optional, this is the default
    failOpen: false            # optional, default false (see below)
    timeoutMs: 15000           # optional, per-scan deadline in ms
```

Get a key at <https://ai-code-security-gate.onrender.com> — pay once in USDC on Base (minimum $1). Every key includes **20 free scans**, then **5 cents per scan**. One intercepted write call = one scan, even for a multi-file patch.

## When the gate cannot verify a write

Fail-closed by default — an unverified write is blocked, with a reason that tells you exactly how to fix it:

- **No key configured / key rejected (401):** blocked; the reason points you to the landing page to get a key.
- **Out of credit (402):** blocked; the reason carries the gate's own top-up instructions.
- **Gate unreachable / timeout:** blocked; the reason names the endpoint and the error.

If you prefer writes to go through unverified when the gate is unavailable, set `failOpen: true`. Not recommended — the whole point of the gate is that unverified code never lands silently.

## Limitations (honest)

- Writes done through the `bash` tool (e.g. `echo ... > file`, `sed -i`) are **not** intercepted — only the file tools (`write`, `edit`, `str_replace_editor`, `apply_patch`) are. Shell writes are a separate surface owned by the harness's sandbox/approval system.
- If an `apply_patch` hunk cannot be matched against the current file, the plugin falls back to scanning the patch's added lines for that file.
- The plugin inspects file content only. It is not a sandbox.
- DeepSeek Harness is in developer preview and warns of compatibility-breaking changes; this plugin targets the `tools/pre-execute` contract documented in the repo at the time of release and will be updated as the harness evolves.

## Development

```sh
npm test        # unit tests (Node's built-in runner, no dependencies)
npm run smoke   # live smoke test: bogus key against the real gate (401, costs nothing)
```

The plugin is a single dependency-free ES module (`index.js`) — no build step. Tests inject a stub `fetch`, so `npm test` never touches the network.

## Links

- Gate service: <https://ai-code-security-gate.onrender.com>
- Gate repo: <https://github.com/mohedwa1234-rgb/ai-code-security-gate>
- DeepSeek Harness: <https://github.com/deepseek-ai/deepseek-harness>
- This plugin is listed under the `dsh-plugin` GitHub topic for the community plugin marketplace.

## License

MIT — see [LICENSE](LICENSE).

---

# بوابة أمان الكود — بلجن DeepSeek Harness

بلجن لـ [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) بيفحص كل ملف الوكيل بده يكتبه أو يعدّله عبر [بوابة أمان الكود](https://ai-code-security-gate.onrender.com) — **قبل ما يوصل للقرص**.

| نتيجة الفحص | شو بصير بالكتابة |
|---|---|
| **PASS** | بتمشي. |
| **WARN** | بتنسأل (نافذة موافقة) قبل ما تمشي. |
| **FAIL** | **بتنمنع**، وبتنعرض المشاكل إلك وللوكيل عشان يصلّح الكود. |

البوابة بتفحص الأسرار المسربة، حقن SQL والأوامر، `eval`/`exec`، فك التسلسل غير الآمن، وأكتر. وما بتخبي أي مشكلة: أي كتابة ممنوعة بتعرض السبب بالضبط.

## كيف بشتغل

البلجن بيركب على نقطة `tools/pre-execute` الموثقة بالـ Harness. قبل ما أداة تعديل ملفات تشتغل، البلجن بيحسب شو رح يكون محتوى الملف **بعد** التعديل وبيبعته لـ `POST /scan` على البوابة:

- `write` — المحتوى الجديد كما هو.
- `edit` / `str_replace_editor` — الملف الحالي من القرص مع التعديل مطبق بالذاكرة.
- `apply_patch` — الباتش مطبق بالذاكرة (باتش متعدد الملفات بينبعت كـ **فحص واحد**).

هيك سر مسرب أو حقن SQL أو `eval` ما بيوصل لمستودعك أبداً — الوكيل بينوقف بلحظة ما بيحاول يكتبها.

## التثبيت

بيلزم DeepSeek Harness و Node.js ‏≥ 20.

**من npm** (بعد النشر):

```sh
dsh plugin --profile web add deepseek-harness-gate
```

**من GitHub** (بيشتغل هلأ — بدون نشر على npm):

```sh
dsh plugin --profile web add github:mohedwa1234-rgb/deepseek-harness-gate
```

**من واجهة الويب:** الإعدادات ← Plugins ← Install bundle، واكتب `deepseek-harness-gate` أو `github:mohedwa1234-rgb/deepseek-harness-gate`.

بدّل `web` باسم ملفك الشخصي إذا بتستخدم غيره. أعد تشغيل `dsh` بعد التثبيت.

## الإعداد — مفتاح البوابة

البلجن بيجي بمفتاح **فارغ** عن قصد: مفتاحك إلك، ومش موجود بهاد المستودع أبداً. ضيفه لملف ملفك الشخصي `~/.dsh/profiles/<profile>/cordis.patch.yml`:

```yaml
- id: gate
  name: deepseek-harness-gate
  config:
    apiKey: sk-gate-...        # مفتاحك — مطلوب
    gateUrl: https://ai-code-security-gate.onrender.com   # اختياري، هاد الافتراضي
    failOpen: false            # اختياري، الافتراضي false
    timeoutMs: 15000           # اختياري، مهلة الفحص بالمللي ثانية
```

جيب مفتاح من <https://ai-code-security-gate.onrender.com> — ادفع مرة وحدة بـ USDC على Base (الحد الأدنى 1 دولار). كل مفتاح معه **20 فحص مجاني**، وبعدين **5 سنت لكل فحص**. كل عملية كتابة معترضة = فحص واحد، حتى لو الباتش فيه عدة ملفات.

## لما البوابة ما تقدر تتحقق من كتابة

الافتراضي: المنع عند الشك — كتابة غير موثقة بتنمنع، مع سبب بيوضح كيف تصلّحها:

- **ما في مفتاح / المفتاح مرفوض (401):** بتنمنع، والسبب بيوجهك لصفحة البوابة لتجيب مفتاح.
- **خلص الرصيد (402):** بتنمنع، والسبب فيه تعليمات الشحن من البوابة نفسها.
- **البوابة مش واصلة / مهلة:** بتنمنع، والسبب بيسمي العنوان والخطأ.

إذا بدك الكتابات تمشي بدون تحقق لما البوابة مش متوفرة، حط `failOpen: true`. مش مستحسن — كل فكرة البوابة إن الكود غير الموثق ما يوصل بصمت أبداً.

## المحدوديات (بصراحة)

- الكتابات عبر أداة `bash` (مثل `echo ... > file` أو `sed -i`) **ما بينعترضوا** — بس أدوات الملفات (`write` و `edit` و `str_replace_editor` و `apply_patch`). كتابات الشل سطح منفصل بتملكه أنظمة الحماية تبع الـ Harness.
- إذا مقطع من `apply_patch` ما طابق الملف الحالي، البلجن بيرجع لفحص الأسطر المضافة بس لهاد الملف.
- البلجن بيفحص محتوى الملفات بس. مش صندوق عزل.
- DeepSeek Harness لسا بنسخة تجريبية وبيحذر من تغييرات بتكسر التوافق؛ هاد البلجن مبني على عقد `tools/pre-execute` الموثق وقت الإصدار ورح يتحدث مع تطور الـ Harness.

## التطوير

```sh
npm test        # اختبارات وحدة (مشغل Node المدمج، بدون اعتماديات)
npm run smoke   # اختبار حي: مفتاح وهمي ضد البوابة الحقيقية (401، بدون تكلفة)
```

البلجن ملف ES واحد بدون اعتماديات (`index.js`) — بدون خطوة بناء.

## الروابط

- خدمة البوابة: <https://ai-code-security-gate.onrender.com>
- مستودع البوابة: <https://github.com/mohedwa1234-rgb/ai-code-security-gate>
- DeepSeek Harness: <https://github.com/deepseek-ai/deepseek-harness>

## الرخصة

MIT — شوف [LICENSE](LICENSE).
