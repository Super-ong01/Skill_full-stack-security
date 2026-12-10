# GitHub — คู่มือจัดเก็บและติดตั้ง Skill

## 1. เตรียม Repository

- แตก ZIP จะได้โฟลเดอร์ `full-stack-security-audit` ซึ่งเป็น root ของ repository
- สร้าง repository ใหม่ชื่อ `full-stack-security-audit` บน https://github.com/new
- แนะนำเริ่มเป็น Private ก่อน หากจะเปิด Public ให้ตรวจเนื้อหาและเลือก license ด้วยตนเอง (ชุดนี้ไม่ได้กำหนด license ให้)
- ไม่ต้องสร้าง README, .gitignore หรือ license อัตโนมัติในหน้า GitHub หากจะ push ชุดไฟล์นี้เข้า repo ว่าง
- ห้ามนำ source code ของลูกค้า, raw scanner output, API key, credential หรือรายงานตรวจระบบจริงมา commit ใน repository ของ Skill

## 2. อัปโหลดผ่านหน้าเว็บ

เปิด repository แล้วเลือก upload files (สำหรับ repository ว่างให้ใช้ลิงก์ uploading an existing file) ลากไฟล์และโฟลเดอร์ **ภายใน** `full-stack-security-audit` เข้าไปโดยรักษาโครงสร้างย่อยไว้ ให้ `SKILL.md` อยู่ที่ root ไม่ซ้อนอีกชั้น ตรวจว่า `.gitignore` ถูกอัปโหลดด้วย แล้ว commit changes

## 3. อัปโหลดผ่าน Git (ทางเลือก)

เปิด PowerShell ในโฟลเดอร์ที่แตก ZIP แล้ว เข้าไปยังโฟลเดอร์ที่มี SKILL.md (ต้องติดตั้ง Git และมีสิทธิ์ repo):

```powershell
cd full-stack-security-audit
git init
git add .
git diff --cached --stat
git diff --cached
git commit -m "Add full-stack security audit skill v2.0"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/full-stack-security-audit.git
git push -u origin main
```

แทน `YOUR_USERNAME` ด้วยชื่อบัญชีจริง ตรวจ staged diff ว่าไม่มีข้อมูลลับก่อน commit หาก repo มี commit อยู่แล้ว ไม่ควร force push ให้ clone repo นั้นแล้วคัดลอกไฟล์เข้าไปแทน

## 4. ติดตั้งจาก GitHub ลงเครื่อง Windows

เลือก Codex หรือ Claude Code อย่างใดอย่างหนึ่ง ใช้ PowerShell (ต้องมีสิทธิ์อ่าน repo; หาก private ให้ authenticate Git ตามปกติ) ตรวจว่าโฟลเดอร์ปลายทางยังไม่มีอยู่ ถ้ามี ให้ตรวจและสำรองก่อนอัปเดต:

```powershell
# Codex — ทุกโปรเจกต์ของผู้ใช้
New-Item -ItemType Directory -Force "$HOME\.agents\skills" | Out-Null
git clone https://github.com/YOUR_USERNAME/full-stack-security-audit.git "$HOME\.agents\skills\full-stack-security-audit"
```

```powershell
# Claude Code — ทุกโปรเจกต์ของผู้ใช้
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
git clone https://github.com/YOUR_USERNAME/full-stack-security-audit.git "$HOME\.claude\skills\full-stack-security-audit"
```

สำหรับติดตั้งเฉพาะโปรเจกต์ ให้ clone ไปที่ `.agents/skills/full-stack-security-audit` หรือ `.claude/skills/full-stack-security-audit` ในโปรเจกต์นั้นแทน เปิด session ใหม่เมื่อจำเป็น แล้วใช้คำสั่งตรวจว่า Skill ถูกโหลดใน PROMPTS.md ข้อ 6

## 5. อัปเดต Skill

เมื่อคุณแก้ไขและ push เวอร์ชันใหม่แล้ว ให้ตรวจ diff ของ commit และความน่าเชื่อถือก่อนอัปเดต ตัวอย่างคำสั่งสำหรับ working tree ที่สะอาด:

```powershell
git -C "$HOME\.agents\skills\full-stack-security-audit" pull --ff-only
```

สำหรับ Claude Code เปลี่ยน `.agents` เป็น `.claude` ห้ามรันสคริปต์จากการอัปเดตที่ยังไม่ได้ตรวจสอบ

## 6. ใช้งานและทดสอบ

ดู README.md สำหรับ Python CLI, PROMPTS.md สำหรับทั้ง 5 โหมด และ references/tools.md สำหรับเครื่องมือเสริม รัน `python -m unittest discover -s tests -v` จาก root ของ Skill เพื่อทดสอบชุดเดิม การผ่าน unit test ไม่ใช่การรับรองว่า scanner ตรวจพบทุกช่องโหว่

การเผยแพร่และติดตั้งจาก GitHub จริงต้องดำเนินการในบัญชีของคุณเอง คู่มือนี้ไม่สร้าง repository, ไม่ push และไม่ติดตั้ง CI/CD อัตโนมัติ
