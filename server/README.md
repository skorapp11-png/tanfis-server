# سيرفر تطبيق تنفيس — مطابقة وإشارات (Node.js + `ws` فقط)

سيرفر WebSocket خفيف: يطابِق مستخدماً مجهولاً مع مستمع حر، ويمرّر حزم إشارات
WebRTC شفافة بينهما. **السيرفر لا يرى نص الرسائل أبداً** ولا يخزّنها ولا
يسجّلها. الطابور والجلسات في الذاكرة فقط وتُمسح فور انتهاء الجلسة.

العقد الكامل: `../PROTOCOL.md` — هذا السيرفر يلتزم به حرفياً.

## التشغيل محلياً

```bash
cd server
npm install
npm start          # المنفذ من PORT، الافتراضي 8080
```

التحقق السريع: `curl http://localhost:8080/health` → `{"ok":true}`

## الاختبارات

```bash
npm test           # يشغّل السيرفر على منفذ مؤقت ويفحص 11 حالة
```

الاختبارات تغطي: قبول مستمع برمز صحيح، إعادة الدخول بنفس الرمز (نفس
المعرّف)، المطابقة، تمرير الإشارة ذهاباً وإياباً حرفياً، تغيير المستمع
(مستمع آخر)، الإنهاء، التقييم بالنجوم، ورفض: رمز مزوّر، رمز منتهي،
رمز ملغى، رمز مجرَّد، حمولة > 64KB، إغراق hello.

## رموز الدعوة (الإدارة فقط — Islam)

```bash
node admin.js issue-invite            # يطبع الرمز مرة واحدة فقط
node admin.js issue-invite --days 3   # صلاحية 3 أيام (الافتراضي 7)
node admin.js list                    # القائمة: hash فقط، بلا رمز صريح
node admin.js revoke <hash-prefix>    # إبطال فوري
node admin.js stats                   # الإحصاءات + مجاميع التقييمات
```

- الرمز: 64 بايت عشوائي (512-bit) بصيغة base64url — نحو 86 حرفاً. يُخزَّن **SHA-256 hash فقط**.
- أول استعمال ناجح يربط الرمز بمعرّف مستمع داخلي عشوائي (للتقييم) — بلا أي معلومة شخصية — **ولا يستهلكه**: الدعوة نفسها تعيد التحقق إلى نفس المعرّف حتى انتهاء صلاحيتها (7 أيام) أو إلغائها أو تجريد صاحبها. لهذا يكفي إدخال الرابط **مرة واحدة**؛ المستمع يغلق التطبيق ويعيد فتحه فيدخل مباشرة في وضع الاستماع.
- **ملاحظة تشغيلية:** بما أن الدعوة صالحة 7 أيام، المستمع الذي تنتهي دعوته يحتاج رمز دعوة جديداً من الإدارة لإعادة الدخول.
- Rate limit على محاولات الدعوة الفاشلة: 5 / 15 دقيقة لكل IP.

## البروتوكول (ملخص)

| الرسالة | الاتجاه | ملاحظات |
|---|---|---|
| `hello` | عميل ← سيرفر | `role: user\|listener`، `inviteToken` للمستمع، `lang: ar\|en\|fr`، `mood` و`convLang` اختياريان |
| `queued` | سيرفر ← مستخدم | `position`، `estimatedWaitSec` |
| `matched` | سيرفر ← الطرفين | `sessionId` عشوائي، `peerRole`، `peerLang` |
| `signal` | الطرفان ↔ سيرفر | `sessionId`، `payload` شفاف ≤ 64KB — يُمرَّر حرفياً بلا قراءة وبلا تسجيل |
| `end` | أي طرف ← سيرفر | `sessionId`، `reason` |
| `heartbeat` | مستمع ← سيرفر | كل 30 ثانية؛ غياب 90 ثانية = غير متصل |
| `rate` | مستخدم ← سيرفر | `sessionId`، `stars` (1–5) — بعد الجلسة فقط، خلال 10 دقائق |
| `change` | مستخدم ← سيرفر | إنهاء الجلسة وإعادة المطابقة مع مستمع **آخر** |
| `rating` | سيرفر ← مستمع | `percent`، `sessions` — للمستمع والإدارة فقط، أبداً للمستخدم |
| `error` | سيرفر ← عميل | `{code}` عام فقط، بلا تفاصيل، ثم يُغلق الاتصال |

## حدود المعدل والتحقق

- `hello`/مطابقة: 10/دقيقة لكل IP. `signal`: 60/دقيقة لكل جلسة.
  `rate`: 5/دقيقة. محاولات دعوة فاشلة: 5/15 دقيقة لكل IP.
- أي رسالة غير `signal` ≤ 16KB. حمولة `signal` ≤ 64KB.
- تحقق صارم من كل حقل (نوع، حجم، صيغة). أي مخالفة → رفض عام وإغلاق.

## السجلات والخصوصية

- السجلات: أحداث اتصال فقط (اتصال/انقطاع/مطابقة/خطأ) بمعرّفات عشوائية.
  **ممنوع:** محتوى رسائل، حمولات إشارة، عناوين IP في السجلات الدائمة.
  الـ IP في الذاكرة فقط للـ rate limiting.
- التقييمات: مجاميع فقط في `data/ratings.json` (عدد الجلسات المقيّمة +
  مجموع النجوم لكل مستمع) — بلا رسائل وبلا هويات.
- الدعوات: `data/invites.json` (hash + انتهاء + استعمال + معرّف المستمع).

## متغيرات البيئة

| المتغير | الافتراضي | المعنى |
|---|---|---|
| `PORT` | `8080` | منفذ الاستماع |
| `HOST` | `0.0.0.0` | واجهة الاستماع (في الإنتاج `127.0.0.1` خلف Caddy) |
| `TLS_CERT` / `TLS_KEY` | — | مسارا شهادة TLS للتشغيل المباشر بـ HTTPS/WSS |
| `TRUST_PROXY` | `0` | `1` خلف reverse proxy لقراءة IP الحقيقي من `X-Forwarded-For` |
| `DATA_DIR` | `./data` | مكان `invites.json` و`ratings.json` |
| `MAX_CONNECTIONS` | `500` | حد الاتصالات المتزامنة |

في الإنتاج: إما TLS مباشر عبر `TLS_CERT`/`TLS_KEY`، أو خلف reverse proxy
(Caddy مع HTTPS تلقائي — انظر `Caddyfile`). العميل يستعمل `wss://` دائماً.

## النشر على Oracle free tier (تحضير فقط — لم يُنشر شيء)

```bash
# على الـ VM (Ubuntu):
sudo apt update && sudo apt install -y nodejs npm caddy
sudo useradd -r -m -d /opt/venting-server venting
sudo mkdir -p /opt/venting-server /var/lib/venting-server/data
sudo cp -r server/* /opt/venting-server/
cd /opt/venting-server && sudo -u venting npm install --omit=dev
sudo chown -R venting:venting /opt/venting-server /var/lib/venting-server
sudo cp venting-server.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now venting-server
# عدّل النطاق في Caddyfile ثم:
sudo cp Caddyfile /etc/caddy/Caddyfile && sudo systemctl reload caddy
# افتح المنفذ 443 فقط في Security List الخاصة بـ Oracle (لا تفتح 8080)
```

الفحص بعد النشر: `sudo journalctl -u venting-server -f`، و
`curl https://vent.example.com/health`.

## البنية

- `server.js` — السيرفر كاملاً: مطابقة، تمرير إشارة، حضور، تقييمات.
- `store.js` — تخزين الدعوات والتقييمات (JSON محلي، كتابة ذرّية).
- `ratelimit.js` — حد المعدل بنافذة منزلقة (ذاكرة فقط).
- `admin.js` — إصدار/إبطال/إحصاء رموز الدعوة.
- `test-client.js` — اختبارات التكامل المحلية (`npm test`).
- `venting-server.service` — وحدة systemd. `Caddyfile` — مثال TLS.
