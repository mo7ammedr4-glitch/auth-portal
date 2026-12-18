# بوابة الدخول وإدارة الحسابات

## التشغيل محلياً
```
npm install
npm start
```
افتح http://localhost:3000 — كلمة مرور المدير تظهر مرة واحدة في الطرفية عند أول تشغيل،
والبريد admin@example.com.

## النشر على Render
1. ارفع الملفات دي على GitHub.
2. Render → New → Web Service → اختار الريبو.
3. Build Command: `npm install` — Start Command: `npm start`.
4. كلمة مرور المدير هتظهر في Logs عند أول تشغيل.

## ملاحظة
البيانات في db.json، وعلى الخطة المجانية في Render الملف بيتصفّر مع كل إعادة تشغيل.
لو هتستخدمه بجد، محتاج قرص ثابت (Persistent Disk) أو قاعدة بيانات.
