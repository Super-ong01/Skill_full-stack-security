# Full-Stack Security Audit Skill v2.0

ชุด Skill สำหรับ Codex / Claude Code และ Python CLI ใช้ตรวจโปรเจกต์ที่เป็นของตนเองหรือได้รับอนุญาตเท่านั้น ไม่ใช่เครื่องมือโจมตีเว็บไซต์ ไม่ใช่การคัดลอก engine ของ Bologu และไม่ใช่การรับรองมาตรฐาน OWASP

## เริ่มต้นใช้งาน

| ไฟล์ | ใช้ทำอะไร |
|---|---|
| [SKILL.md](SKILL.md) | คำสั่งหลักสำหรับ AI Agent |
| [PROMPTS.md](PROMPTS.md) | Prompt พร้อมใช้ทั้ง 5 โหมด และคำสั่งตรวจการติดตั้ง |
| [GITHUB-SETUP.md](GITHUB-SETUP.md) | วิธีขึ้น GitHub และ clone ติดตั้ง/อัปเดตบน Windows |
| [references/checklist.md](references/checklist.md) | Checklist 312 ข้อ |
| [references/tools.md](references/tools.md) | คู่มือเครื่องมือตรวจเสริม |

ชุด GitHub-ready นี้ใช้ scanner และ catalog ของ V2.0 เดิม เพิ่มคู่มือและ prompts โดยไม่เปลี่ยนกฎตรวจสอบ ไม่รวม external scanner binaries และไม่ได้สร้าง repository หรือ CI/CD ให้แล้ว

## ติดตั้ง (Windows / macOS / Linux)
แตก ZIP และนำโฟลเดอร์ `full-stack-security-audit` ทั้งโฟลเดอร์ไปไว้ที่ `.agents/skills/` ในโปรเจกต์สำหรับ Codex หรือ `.claude/skills/` สำหรับ Claude Code. ติดตั้งระดับผู้ใช้ได้ที่ `~/.agents/skills/` หรือ `~/.claude/skills/` ตาม agent. ตรวจสอบว่ามี SKILL.md อยู่ใต้โฟลเดอร์ชื่อ skill โดยตรง ไม่ซ้อนอีกชั้น. Python 3.9+ สำหรับ CLI; ไม่ต้อง pip install.

สั่ง AI: `ใช้ full-stack-security-audit โหมด Full ตรวจโปรเจกต์นี้แบบ read-only สร้างรายงานภาษาไทยและระบุรายการที่ยังไม่ได้ตรวจ ห้ามแก้ไฟล์โปรเจกต์หรือออก network โดยไม่ได้อนุญาต`

## รัน CLI ด้วยตัวเอง
จากโฟลเดอร์ skill (Windows ใช้ `py -3` แทน `python` ได้):

```sh
python scripts/audit.py --project "C:/Projects/MyApp" --out "C:/Projects/MyApp-audit-01" --mode full
```

เปลี่ยน path เป็นโปรเจกต์ของตนเองและ output ที่ยังไม่มีอยู่ (parent ต้องมีอยู่แล้ว) เก็บรายงานในพื้นที่ private นอก repository. ได้ audit.json, controls.json และ SECURITY-REPORT.md. CLI ไม่ใช้ AI, ไม่ออก network, ไม่รันโค้ดในโปรเจกต์ และไม่แก้ไฟล์ต้นฉบับ. รายการ REVIEW คือสิ่งที่ต้องตรวจยืนยัน ไม่ใช่ช่องโหว่ที่พิสูจน์แล้ว.

หลัง AI/ผู้ตรวจสอบอัปเดตสถานะพร้อมหลักฐาน:

```sh
python scripts/coverage.py "C:/Projects/MyApp-audit-01/controls.json"
```

ทดสอบ toolkit:

```sh
python -m unittest discover -s tests -v
```

## สิ่งที่มีจริงใน V2
- 312 control objectives ใน 24 หมวด; checklist ใช้สำหรับ agent review และ manual verification ไม่ใช่ automated tests 312 ตัว.
- 18 local heuristic rules; inventory technology indicators; bounded text scan; output ไม่คัดลอก matched source/secret values.
- 3 JSON import adapters สำหรับ Gitleaks, Semgrep, OSV-Scanner (ผู้ใช้ต้องติดตั้งและรันเองหรือให้ agent รันโดยได้รับอนุญาต).
- Coverage validator, final report template, safe staging verification playbook และ regression test ของ toolkit.
- Quick / Deep / Full เป็น workflow; CLI Deep กับ Full ใช้ heuristics ชุดเดียวกัน. Fix/retest และ continuous CI เป็นขั้นตอนที่ agent ทำได้เมื่ออนุญาต ไม่ใช่ automation ที่ติดตั้งให้แล้ว.

## ข้อจำกัด
Regex อาจ false positive/negative, ไม่วิเคราะห์ data flow ทั้งหมด ไม่ตรวจ Git history, build artifacts, dependencies, CVE database, live URL, cloud, DB หรือ runtime โดยอัตโนมัติ. รองรับ text UTF-8 เท่านั้น; ข้ามไฟล์ใหญ่ บางนามสกุล symlink และโฟลเดอร์ที่กำหนด. ชื่อไฟล์อาจมีข้อมูลอ่อนไหว ให้ตรวจรายงานก่อนแชร์. ควรรันใน snapshot ที่ไม่มีการแก้ไฟล์พร้อมกัน. เครื่องมือภายนอกไม่ได้รวมใน ZIP และไม่ได้ทดสอบ end-to-end ใน environment นี้. รายงานเริ่มต้นไม่มี PASS; ใช้ agent/ผู้ตรวจสอบยืนยันแต่ละ control. ไม่มีการรับประกันว่าปลอดภัย 100%.

ดู `references/tools.md`, `references/verification.md` และ `references/checklist.md` สำหรับรายละเอียด.
"# Skill_full-stack-security" 
