import type { Config, Context } from "@netlify/functions";
import { and, desc, eq, gt, inArray, lt, sql } from "drizzle-orm";
import { db } from "../../db/index.js";
import { activityLog, sessions, staff, students, supervisorClasses } from "../../db/schema.js";
import {
  bearerToken,
  generatePin,
  hashPassword,
  hashToken,
  newToken,
  safeEqual,
  verifyPassword,
} from "../../server/auth.js";

type Staff = typeof staff.$inferSelect;
type Student = typeof students.$inferSelect;

const MAX_ATTEMPTS = 5;
const LOCK_MINUTES = 15;
const STAFF_SESSION_HOURS = 12;
const STUDENT_SESSION_HOURS = 8;
const TOTAL_LESSONS = 37;
const TOTAL_UNITS = 6;
const BLOOM_IDS = new Set(["remember", "understand", "apply", "analyze", "evaluate", "create"]);

class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

const json = (data: unknown, status = 200) =>
  Response.json(data, { status, headers: { "cache-control": "no-store" } });

const fail = (status: number, message: string): never => {
  throw new HttpError(status, message);
};

async function readBody(req: Request): Promise<Record<string, any>> {
  try {
    const body = await req.json();
    return body && typeof body === "object" ? body : {};
  } catch {
    return {};
  }
}

const str = (v: unknown, max = 200) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const clampInt = (v: unknown, min: number, max: number) => {
  const n = Math.round(Number(v));
  return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : min;
};
const isLocked = (lockedUntil: Date | null) => Boolean(lockedUntil && lockedUntil.getTime() > Date.now());

// ==================== SERIALIZERS ====================
function studentForStaff(s: Student) {
  return {
    id: s.id,
    name: s.name,
    className: s.className,
    pin: s.pin,
    status: s.status,
    locked: isLocked(s.lockedUntil),
    lockedUntil: s.lockedUntil,
    failedAttempts: s.failedAttempts,
    coursework: s.coursework,
    participation: s.participation,
    exams: s.exams,
    completedLessons: s.completedLessons,
    completedUnitsExams: s.completedUnitExams,
    bloomStats: s.bloomStats,
    answeredCount: (s.answeredQuestions || []).length,
    note: s.note,
    loginCount: s.loginCount,
    lastLoginAt: s.lastLoginAt,
    lastActivityAt: s.lastActivityAt,
    pinUpdatedAt: s.pinUpdatedAt,
    createdAt: s.createdAt,
  };
}

// Students never receive login data (PIN, lock state) — only their own learning record.
function studentForSelf(s: Student) {
  return {
    id: s.id,
    name: s.name,
    className: s.className,
    coursework: s.coursework,
    participation: s.participation,
    exams: s.exams,
    completedLessons: s.completedLessons,
    completedUnitsExams: s.completedUnitExams,
    bloomStats: s.bloomStats,
    answeredQuestions: s.answeredQuestions,
    note: s.note,
    lastLoginAt: s.lastLoginAt,
  };
}

async function staffProfile(member: Staff) {
  const classes =
    member.role === "teacher"
      ? null
      : (await db.select().from(supervisorClasses).where(eq(supervisorClasses.staffId, member.id))).map(
          (r) => r.className,
        );
  return {
    id: member.id,
    username: member.username,
    displayName: member.displayName,
    role: member.role,
    canEditGrades: member.role === "teacher" || member.canEditGrades,
    classes,
  };
}

async function logActivity(entry: { studentId?: string | null; className?: string | null; type: string; detail?: string; actor?: string }) {
  await db.insert(activityLog).values({
    studentId: entry.studentId ?? null,
    className: entry.className ?? null,
    type: entry.type,
    detail: entry.detail ?? "",
    actor: entry.actor ?? "",
  });
}

// ==================== SESSIONS ====================
async function createSession(kind: "staff" | "student", subjectId: string, hours: number) {
  const token = newToken();
  await db.insert(sessions).values({
    tokenHash: hashToken(token),
    kind,
    subjectId,
    expiresAt: new Date(Date.now() + hours * 3600 * 1000),
  });
  // Opportunistic cleanup of expired sessions.
  await db.delete(sessions).where(lt(sessions.expiresAt, new Date()));
  return token;
}

async function sessionFor(req: Request, kind: "staff" | "student") {
  const token = bearerToken(req);
  if (!token) return null;
  const [row] = await db
    .select()
    .from(sessions)
    .where(and(eq(sessions.tokenHash, hashToken(token)), eq(sessions.kind, kind), gt(sessions.expiresAt, new Date())));
  return row ?? null;
}

type StaffCtx = { member: Staff; classes: string[] | null; isTeacher: boolean; canEditGrades: boolean };

async function requireStaff(req: Request): Promise<StaffCtx> {
  const session = await sessionFor(req, "staff");
  if (!session) fail(401, "انتهت الجلسة، يرجى تسجيل الدخول مجدداً.");
  const [member] = await db.select().from(staff).where(eq(staff.id, Number(session!.subjectId)));
  if (!member || !member.active) fail(401, "الحساب غير مفعّل.");
  const isTeacher = member.role === "teacher";
  const classes = isTeacher
    ? null
    : (await db.select().from(supervisorClasses).where(eq(supervisorClasses.staffId, member.id))).map((r) => r.className);
  return { member, classes, isTeacher, canEditGrades: isTeacher || member.canEditGrades };
}

function requireTeacher(ctx: StaffCtx) {
  if (!ctx.isTeacher) fail(403, "هذا الإجراء متاح لمعلم المادة فقط.");
}

async function requireStudent(req: Request): Promise<Student> {
  const session = await sessionFor(req, "student");
  if (!session) fail(401, "انتهت الجلسة، يرجى تسجيل الدخول مجدداً.");
  const [stu] = await db.select().from(students).where(eq(students.id, session!.subjectId));
  if (!stu) fail(401, "الحساب غير موجود.");
  if (stu!.status !== "active") fail(403, "تم إيقاف هذا الحساب مؤقتاً، يرجى مراجعة معلم المادة.");
  return stu!;
}

async function loadAccessibleStudent(ctx: StaffCtx, id: string): Promise<Student> {
  const [stu] = await db.select().from(students).where(eq(students.id, id));
  if (!stu) fail(404, "الطالب غير موجود.");
  if (ctx.classes && !ctx.classes.includes(stu!.className)) fail(403, "هذا الطالب خارج الفصول المسندة إليك.");
  return stu!;
}

async function nextStudentNumber(): Promise<number> {
  const rows = await db.select({ id: students.id }).from(students);
  let max = 100;
  for (const r of rows) {
    const m = r.id.match(/^ST-(\d+)$/i);
    if (m) max = Math.max(max, Number(m[1]));
  }
  return max + 1;
}

// ==================== HANDLERS ====================
async function handleSetupStatus() {
  const [row] = await db.select({ count: sql<number>`count(*)::int` }).from(staff).where(eq(staff.role, "teacher"));
  return json({ teacherExists: (row?.count ?? 0) > 0 });
}

async function handleSetup(req: Request) {
  const body = await readBody(req);
  const displayName = str(body.displayName, 120);
  const username = str(body.username, 60).toLowerCase();
  const password = typeof body.password === "string" ? body.password : "";
  if (!displayName || !/^[a-z0-9._-]{3,60}$/.test(username)) fail(400, "اسم المستخدم يجب أن يكون 3 أحرف إنجليزية أو أرقام على الأقل.");
  if (password.length < 8) fail(400, "كلمة المرور يجب ألا تقل عن 8 أحرف.");

  const [existing] = await db.select({ id: staff.id }).from(staff).where(eq(staff.role, "teacher")).limit(1);
  if (existing) fail(409, "تمت تهيئة حساب المعلم مسبقاً.");

  const [member] = await db
    .insert(staff)
    .values({ username, displayName, role: "teacher", passwordHash: await hashPassword(password), canEditGrades: true })
    .returning();
  const token = await createSession("staff", String(member.id), STAFF_SESSION_HOURS);
  return json({ token, profile: await staffProfile(member) }, 201);
}

async function handleStaffLogin(req: Request) {
  const body = await readBody(req);
  const username = str(body.username, 60).toLowerCase();
  const password = typeof body.password === "string" ? body.password : "";
  const [member] = await db.select().from(staff).where(eq(staff.username, username));
  if (!member) fail(401, "اسم المستخدم أو كلمة المرور غير صحيحة.");
  if (isLocked(member!.lockedUntil)) fail(423, `تم قفل الحساب مؤقتاً بسبب محاولات متكررة. حاول بعد ${LOCK_MINUTES} دقيقة.`);
  if (!member!.active) fail(403, "تم إيقاف هذا الحساب من قبل معلم المادة.");

  if (!(await verifyPassword(password, member!.passwordHash))) {
    const attempts = member!.failedAttempts + 1;
    await db
      .update(staff)
      .set({
        failedAttempts: attempts >= MAX_ATTEMPTS ? 0 : attempts,
        lockedUntil: attempts >= MAX_ATTEMPTS ? new Date(Date.now() + LOCK_MINUTES * 60000) : member!.lockedUntil,
      })
      .where(eq(staff.id, member!.id));
    fail(401, "اسم المستخدم أو كلمة المرور غير صحيحة.");
  }

  await db.update(staff).set({ failedAttempts: 0, lockedUntil: null, lastLoginAt: new Date() }).where(eq(staff.id, member!.id));
  const token = await createSession("staff", String(member!.id), STAFF_SESSION_HOURS);
  return json({ token, profile: await staffProfile(member!) });
}

async function handleStudentLogin(req: Request) {
  const body = await readBody(req);
  const studentId = str(body.studentId, 40);
  const pin = str(body.pin, 20);
  if (!studentId || !pin) fail(400, "يرجى إدخال رقم الطالب والرمز السري.");

  const [stu] = await db.select().from(students).where(sql`upper(${students.id}) = upper(${studentId})`);
  const genericError = "رقم الطالب أو الرمز السري غير صحيح.";
  if (!stu) fail(401, genericError);
  if (isLocked(stu!.lockedUntil)) fail(423, `تم قفل الحساب مؤقتاً بسبب محاولات دخول خاطئة متكررة. حاول بعد ${LOCK_MINUTES} دقيقة أو راجع معلم المادة.`);
  if (stu!.status !== "active") fail(403, "تم إيقاف هذا الحساب مؤقتاً، يرجى مراجعة معلم المادة أو مشرف الفصل.");

  if (!safeEqual(pin, stu!.pin)) {
    const attempts = stu!.failedAttempts + 1;
    const lockNow = attempts >= MAX_ATTEMPTS;
    await db
      .update(students)
      .set({
        failedAttempts: lockNow ? 0 : attempts,
        lockedUntil: lockNow ? new Date(Date.now() + LOCK_MINUTES * 60000) : stu!.lockedUntil,
      })
      .where(eq(students.id, stu!.id));
    await logActivity({
      studentId: stu!.id,
      className: stu!.className,
      type: lockNow ? "locked" : "login_failed",
      detail: lockNow ? "قفل تلقائي بعد 5 محاولات خاطئة" : `محاولة دخول خاطئة (${attempts}/${MAX_ATTEMPTS})`,
      actor: "النظام",
    });
    fail(401, genericError);
  }

  const now = new Date();
  const [updated] = await db
    .update(students)
    .set({ failedAttempts: 0, lockedUntil: null, lastLoginAt: now, lastActivityAt: now, loginCount: stu!.loginCount + 1 })
    .where(eq(students.id, stu!.id))
    .returning();
  await logActivity({ studentId: stu!.id, className: stu!.className, type: "login", detail: "تسجيل دخول ناجح", actor: "الطالب" });
  const token = await createSession("student", stu!.id, STUDENT_SESSION_HOURS);
  return json({ token, student: studentForSelf(updated) });
}

async function handleLogout(req: Request) {
  const token = bearerToken(req);
  if (token) await db.delete(sessions).where(eq(sessions.tokenHash, hashToken(token)));
  return json({ ok: true });
}

async function handleStudentProgress(req: Request) {
  const stu = await requireStudent(req);
  const body = await readBody(req);
  const type = str(body.type, 20);
  const patch: Partial<Student> = { lastActivityAt: new Date() };
  let detail = "";
  let recorded = false;
  let earned = 0;

  if (type === "lesson") {
    const lessonId = clampInt(body.lessonId, 1, TOTAL_LESSONS);
    if (!stu.completedLessons.includes(lessonId)) {
      patch.completedLessons = [...stu.completedLessons, lessonId];
      patch.participation = Math.min(20, stu.participation + 1);
      detail = `إتقان الدرس رقم ${lessonId}`;
      recorded = true;
    }
  } else if (type === "exam") {
    const unitId = clampInt(body.unitId, 1, TOTAL_UNITS);
    const total = clampInt(body.total, 1, 50);
    const correct = clampInt(body.correct, 0, total);
    if (!stu.completedUnitExams.includes(unitId)) {
      earned = Math.round((correct / total) * 10);
      patch.completedUnitExams = [...stu.completedUnitExams, unitId];
      patch.exams = Math.min(60, stu.exams + earned);
      detail = `تقويم الوحدة ${unitId}: ${correct}/${total} (+${earned})`;
      recorded = true;
    }
  } else if (type === "qbank") {
    const questionId = str(body.questionId, 80);
    const bloomId = str(body.bloomId, 20);
    if (!questionId || !BLOOM_IDS.has(bloomId)) fail(400, "بيانات السؤال غير صالحة.");
    if (!stu.answeredQuestions.includes(questionId)) {
      const correct = body.correct === true;
      const bonus = body.bonus === 2 ? 2 : 1;
      const stats = { ...stu.bloomStats };
      const rec = stats[bloomId] || { correct: 0, total: 0 };
      stats[bloomId] = { correct: rec.correct + (correct ? 1 : 0), total: rec.total + 1 };
      patch.bloomStats = stats;
      patch.answeredQuestions = [...stu.answeredQuestions, questionId].slice(-500);
      if (correct) patch.participation = Math.min(20, stu.participation + bonus);
      detail = `بنك الأسئلة (${bloomId}): ${correct ? "إجابة صحيحة" : "إجابة خاطئة"}`;
      recorded = true;
    }
  } else {
    fail(400, "نوع النشاط غير معروف.");
  }

  const [updated] = await db.update(students).set(patch).where(eq(students.id, stu.id)).returning();
  if (recorded && type !== "qbank") {
    await logActivity({ studentId: stu.id, className: stu.className, type, detail, actor: "الطالب" });
  }
  return json({ recorded, earned, student: studentForSelf(updated) });
}

async function listStudents(ctx: StaffCtx) {
  if (ctx.classes && ctx.classes.length === 0) return [];
  const rows = ctx.classes
    ? await db.select().from(students).where(inArray(students.className, ctx.classes)).orderBy(students.className, students.name)
    : await db.select().from(students).orderBy(students.className, students.name);
  return rows.map(studentForStaff);
}

async function handleAddStudent(ctx: StaffCtx, req: Request) {
  requireTeacher(ctx);
  const body = await readBody(req);
  const name = str(body.name, 160);
  const className = str(body.className, 80);
  let id = str(body.id, 40);
  let pin = str(body.pin, 12);
  if (!name || !className) fail(400, "يرجى إدخال اسم الطالب والفصل.");
  if (!id) id = `ST-${await nextStudentNumber()}`;
  if (!/^[\p{L}\p{N}._-]{2,40}$/u.test(id)) fail(400, "الرقم التعريفي يجب أن يحتوي على أحرف أو أرقام فقط.");
  if (!pin) pin = generatePin();
  if (!/^\d{4,12}$/.test(pin)) fail(400, "الرمز السري يجب أن يتكون من 4 إلى 12 رقماً.");

  const [dup] = await db.select({ id: students.id }).from(students).where(sql`upper(${students.id}) = upper(${id})`);
  if (dup) fail(409, "الرقم التعريفي مسجل لطالب آخر، اختر رقماً مختلفاً.");

  const [created] = await db.insert(students).values({ id, name, className, pin }).returning();
  await logActivity({ studentId: id, className, type: "created", detail: "إنشاء حساب الطالب", actor: ctx.member.displayName });
  return json({ student: studentForStaff(created) }, 201);
}

async function handleBulkStudents(ctx: StaffCtx, req: Request) {
  requireTeacher(ctx);
  const body = await readBody(req);
  const className = str(body.className, 80);
  const names: string[] = Array.isArray(body.names)
    ? body.names.map((n: unknown) => str(n, 160)).filter((n: string) => n.length > 1).slice(0, 200)
    : [];
  if (!className || names.length === 0) fail(400, "يرجى إدخال اسم الفصل وقائمة الأسماء.");

  let num = await nextStudentNumber();
  const values = names.map((name) => ({ id: `ST-${num++}`, name, className, pin: generatePin() }));
  const created = await db.insert(students).values(values).returning();
  await logActivity({ className, type: "created", detail: `تسجيل ${created.length} طالباً دفعة واحدة`, actor: ctx.member.displayName });
  return json({ students: created.map(studentForStaff) }, 201);
}

// Imports a backup exported from the previous device-only version of the platform.
async function handleImportStudents(ctx: StaffCtx, req: Request) {
  requireTeacher(ctx);
  const body = await readBody(req);
  const list: any[] = Array.isArray(body.students) ? body.students.slice(0, 1000) : [];
  if (list.length === 0) fail(400, "لا توجد بيانات طلاب في الملف.");

  const existing = new Set((await db.select({ id: students.id }).from(students)).map((r) => r.id.toUpperCase()));
  let num = await nextStudentNumber();
  let imported = 0;
  let skipped = 0;
  const intList = (v: unknown, max: number) =>
    Array.isArray(v) ? [...new Set(v.map((x) => Math.round(Number(x))).filter((x) => x >= 1 && x <= max))] : [];

  for (const s of list) {
    const name = str(s?.name, 160);
    const className = str(s?.className, 80) || "غير محدد";
    if (!name) {
      skipped++;
      continue;
    }
    let id = str(s?.id, 40);
    if (!id || !/^[\p{L}\p{N}._-]{2,40}$/u.test(id)) id = `ST-${num++}`;
    if (existing.has(id.toUpperCase())) {
      skipped++;
      continue;
    }
    const rawPin = str(String(s?.pin ?? ""), 12);
    const pin = /^\d{4,12}$/.test(rawPin) ? rawPin : generatePin();
    const bloom: Record<string, { correct: number; total: number }> = {};
    if (s?.bloomStats && typeof s.bloomStats === "object") {
      for (const key of Object.keys(s.bloomStats)) {
        if (!BLOOM_IDS.has(key)) continue;
        const total = clampInt(s.bloomStats[key]?.total, 0, 10000);
        bloom[key] = { total, correct: clampInt(s.bloomStats[key]?.correct, 0, total) };
      }
    }
    await db.insert(students).values({
      id,
      name,
      className,
      pin,
      coursework: clampInt(s?.coursework, 0, 20),
      participation: clampInt(s?.participation, 0, 20),
      exams: clampInt(s?.exams, 0, 60),
      completedLessons: intList(s?.completedLessons, TOTAL_LESSONS),
      completedUnitExams: intList(s?.completedUnitsExams, TOTAL_UNITS),
      bloomStats: bloom,
      note: str(s?.note, 1000),
    });
    existing.add(id.toUpperCase());
    imported++;
  }
  await logActivity({ type: "created", detail: `استيراد ${imported} سجل طالب من نسخة احتياطية`, actor: ctx.member.displayName });
  return json({ imported, skipped });
}

async function handleUpdateStudent(ctx: StaffCtx, id: string, req: Request) {
  const stu = await loadAccessibleStudent(ctx, id);
  const body = await readBody(req);
  const patch: Partial<Student> = {};
  const notes: string[] = [];

  const gradeFields = ["coursework", "participation", "exams", "note"].filter((k) => k in body);
  if (gradeFields.length) {
    if (!ctx.canEditGrades) fail(403, "ليست لديك صلاحية تعديل الدرجات.");
    if ("coursework" in body) patch.coursework = clampInt(body.coursework, 0, 20);
    if ("participation" in body) patch.participation = clampInt(body.participation, 0, 20);
    if ("exams" in body) patch.exams = clampInt(body.exams, 0, 60);
    if ("note" in body) patch.note = str(body.note, 1000);
    notes.push("تحديث الدرجات/الملاحظات");
  }
  if ("name" in body || "className" in body) {
    requireTeacher(ctx);
    const name = str(body.name, 160);
    const className = str(body.className, 80);
    if ("name" in body && name) patch.name = name;
    if ("className" in body && className) patch.className = className;
    notes.push("تعديل البيانات الأساسية");
  }
  if ("status" in body) {
    const status = body.status === "suspended" ? "suspended" : "active";
    patch.status = status;
    if (status === "suspended") {
      await db.delete(sessions).where(and(eq(sessions.kind, "student"), eq(sessions.subjectId, stu.id)));
    }
    await logActivity({
      studentId: stu.id,
      className: stu.className,
      type: status === "suspended" ? "suspended" : "activated",
      detail: status === "suspended" ? "إيقاف الحساب" : "تفعيل الحساب",
      actor: ctx.member.displayName,
    });
  }
  if (Object.keys(patch).length === 0) return json({ student: studentForStaff(stu) });

  const [updated] = await db.update(students).set(patch).where(eq(students.id, stu.id)).returning();
  if (notes.length) {
    await logActivity({ studentId: stu.id, className: updated.className, type: "grades", detail: notes.join(" • "), actor: ctx.member.displayName });
  }
  return json({ student: studentForStaff(updated) });
}

async function handleResetPin(ctx: StaffCtx, id: string, req: Request) {
  const stu = await loadAccessibleStudent(ctx, id);
  const body = await readBody(req);
  const requested = str(body.pin, 12);
  if (requested && !/^\d{4,12}$/.test(requested)) fail(400, "الرمز السري يجب أن يتكون من 4 إلى 12 رقماً.");
  const pin = requested || generatePin();
  const [updated] = await db
    .update(students)
    .set({ pin, pinUpdatedAt: new Date(), failedAttempts: 0, lockedUntil: null })
    .where(eq(students.id, stu.id))
    .returning();
  await db.delete(sessions).where(and(eq(sessions.kind, "student"), eq(sessions.subjectId, stu.id)));
  await logActivity({ studentId: stu.id, className: stu.className, type: "pin_reset", detail: "إعادة تعيين الرمز السري", actor: ctx.member.displayName });
  return json({ student: studentForStaff(updated) });
}

async function handleUnlock(ctx: StaffCtx, id: string) {
  const stu = await loadAccessibleStudent(ctx, id);
  const [updated] = await db
    .update(students)
    .set({ failedAttempts: 0, lockedUntil: null })
    .where(eq(students.id, stu.id))
    .returning();
  await logActivity({ studentId: stu.id, className: stu.className, type: "unlocked", detail: "فك قفل الحساب", actor: ctx.member.displayName });
  return json({ student: studentForStaff(updated) });
}

async function handleSignOutStudent(ctx: StaffCtx, id: string) {
  const stu = await loadAccessibleStudent(ctx, id);
  await db.delete(sessions).where(and(eq(sessions.kind, "student"), eq(sessions.subjectId, stu.id)));
  await logActivity({ studentId: stu.id, className: stu.className, type: "signout", detail: "إنهاء جميع جلسات الطالب", actor: ctx.member.displayName });
  return json({ ok: true });
}

async function handleDeleteStudent(ctx: StaffCtx, id: string) {
  requireTeacher(ctx);
  const stu = await loadAccessibleStudent(ctx, id);
  await db.delete(sessions).where(and(eq(sessions.kind, "student"), eq(sessions.subjectId, stu.id)));
  await db.delete(students).where(eq(students.id, stu.id));
  await logActivity({ studentId: stu.id, className: stu.className, type: "deleted", detail: `حذف حساب الطالب ${stu.name}`, actor: ctx.member.displayName });
  return json({ ok: true });
}

async function handleClearStudents(ctx: StaffCtx, req: Request) {
  requireTeacher(ctx);
  const body = await readBody(req);
  if (body.confirm !== "DELETE_ALL") fail(400, "يلزم تأكيد المسح.");
  await db.delete(sessions).where(eq(sessions.kind, "student"));
  await db.delete(students);
  await db.delete(activityLog);
  await logActivity({ type: "deleted", detail: "مسح جميع سجلات الطلاب", actor: ctx.member.displayName });
  return json({ ok: true });
}

async function handleActivity(ctx: StaffCtx, url: URL) {
  const studentId = str(url.searchParams.get("studentId"), 40);
  const limit = clampInt(url.searchParams.get("limit") || 60, 1, 300);
  if (studentId) {
    await loadAccessibleStudent(ctx, studentId);
    const rows = await db
      .select()
      .from(activityLog)
      .where(eq(activityLog.studentId, studentId))
      .orderBy(desc(activityLog.createdAt))
      .limit(limit);
    return json({ activity: rows });
  }
  if (ctx.classes && ctx.classes.length === 0) return json({ activity: [] });
  const rows = ctx.classes
    ? await db
        .select()
        .from(activityLog)
        .where(inArray(activityLog.className, ctx.classes))
        .orderBy(desc(activityLog.createdAt))
        .limit(limit)
    : await db.select().from(activityLog).orderBy(desc(activityLog.createdAt)).limit(limit);
  return json({ activity: rows });
}

// ==================== SUPERVISORS (teacher only) ====================
async function listSupervisors() {
  const rows = await db.select().from(staff).where(eq(staff.role, "supervisor")).orderBy(staff.displayName);
  const assignments = await db.select().from(supervisorClasses);
  return rows.map((r) => ({
    id: r.id,
    username: r.username,
    displayName: r.displayName,
    active: r.active,
    canEditGrades: r.canEditGrades,
    locked: isLocked(r.lockedUntil),
    lastLoginAt: r.lastLoginAt,
    createdAt: r.createdAt,
    classes: assignments.filter((a) => a.staffId === r.id).map((a) => a.className),
  }));
}

function cleanClasses(v: unknown): string[] {
  return Array.isArray(v) ? [...new Set(v.map((c) => str(c, 80)).filter(Boolean))].slice(0, 50) : [];
}

async function setSupervisorClasses(staffId: number, classes: string[]) {
  await db.delete(supervisorClasses).where(eq(supervisorClasses.staffId, staffId));
  if (classes.length) {
    await db.insert(supervisorClasses).values(classes.map((className) => ({ staffId, className })));
  }
}

async function handleAddSupervisor(ctx: StaffCtx, req: Request) {
  requireTeacher(ctx);
  const body = await readBody(req);
  const displayName = str(body.displayName, 120);
  const username = str(body.username, 60).toLowerCase();
  const password = typeof body.password === "string" ? body.password : "";
  if (!displayName) fail(400, "يرجى إدخال اسم المشرف.");
  if (!/^[a-z0-9._-]{3,60}$/.test(username)) fail(400, "اسم المستخدم يجب أن يكون 3 أحرف إنجليزية أو أرقام على الأقل.");
  if (password.length < 8) fail(400, "كلمة مرور المشرف يجب ألا تقل عن 8 أحرف.");
  const [dup] = await db.select({ id: staff.id }).from(staff).where(eq(staff.username, username));
  if (dup) fail(409, "اسم المستخدم مستخدم مسبقاً.");

  const [member] = await db
    .insert(staff)
    .values({
      username,
      displayName,
      role: "supervisor",
      passwordHash: await hashPassword(password),
      canEditGrades: body.canEditGrades === true,
    })
    .returning();
  await setSupervisorClasses(member.id, cleanClasses(body.classes));
  return json({ supervisors: await listSupervisors() }, 201);
}

async function handleUpdateSupervisor(ctx: StaffCtx, id: number, req: Request) {
  requireTeacher(ctx);
  const [member] = await db.select().from(staff).where(and(eq(staff.id, id), eq(staff.role, "supervisor")));
  if (!member) fail(404, "المشرف غير موجود.");
  const body = await readBody(req);
  const patch: Partial<Staff> = {};
  if ("displayName" in body && str(body.displayName, 120)) patch.displayName = str(body.displayName, 120);
  if ("active" in body) patch.active = body.active === true;
  if ("canEditGrades" in body) patch.canEditGrades = body.canEditGrades === true;
  if ("password" in body) {
    const password = typeof body.password === "string" ? body.password : "";
    if (password.length < 8) fail(400, "كلمة مرور المشرف يجب ألا تقل عن 8 أحرف.");
    patch.passwordHash = await hashPassword(password);
    patch.failedAttempts = 0;
    patch.lockedUntil = null;
  }
  if (Object.keys(patch).length) await db.update(staff).set(patch).where(eq(staff.id, id));
  if ("classes" in body) await setSupervisorClasses(id, cleanClasses(body.classes));
  if (patch.active === false || patch.passwordHash) {
    await db.delete(sessions).where(and(eq(sessions.kind, "staff"), eq(sessions.subjectId, String(id))));
  }
  return json({ supervisors: await listSupervisors() });
}

async function handleDeleteSupervisor(ctx: StaffCtx, id: number) {
  requireTeacher(ctx);
  await db.delete(sessions).where(and(eq(sessions.kind, "staff"), eq(sessions.subjectId, String(id))));
  await db.delete(staff).where(and(eq(staff.id, id), eq(staff.role, "supervisor")));
  return json({ supervisors: await listSupervisors() });
}

async function handleChangeOwnPassword(ctx: StaffCtx, req: Request) {
  const body = await readBody(req);
  const current = typeof body.currentPassword === "string" ? body.currentPassword : "";
  const next = typeof body.newPassword === "string" ? body.newPassword : "";
  if (!(await verifyPassword(current, ctx.member.passwordHash))) fail(400, "كلمة المرور الحالية غير صحيحة.");
  if (next.length < 8) fail(400, "كلمة المرور الجديدة يجب ألا تقل عن 8 أحرف.");
  await db.update(staff).set({ passwordHash: await hashPassword(next) }).where(eq(staff.id, ctx.member.id));
  const token = bearerToken(req)!;
  await db
    .delete(sessions)
    .where(and(eq(sessions.kind, "staff"), eq(sessions.subjectId, String(ctx.member.id)), sql`${sessions.tokenHash} <> ${hashToken(token)}`));
  return json({ ok: true });
}

// ==================== ROUTER ====================
async function route(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const parts = url.pathname.replace(/^\/api\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  const method = req.method.toUpperCase();
  const [a, b, c, d] = parts;

  if (a === "setup" && !b) {
    if (method === "GET") return handleSetupStatus();
    if (method === "POST") return handleSetup(req);
  }
  if (a === "auth") {
    if (b === "staff" && method === "POST") return handleStaffLogin(req);
    if (b === "student" && method === "POST") return handleStudentLogin(req);
    if (b === "logout" && method === "POST") return handleLogout(req);
  }
  if (a === "student") {
    if (b === "me" && method === "GET") return json({ student: studentForSelf(await requireStudent(req)) });
    if (b === "progress" && method === "POST") return handleStudentProgress(req);
  }
  if (a === "staff") {
    const ctx = await requireStaff(req);
    if (b === "me" && method === "GET") return json({ profile: await staffProfile(ctx.member) });
    if (b === "password" && method === "POST") return handleChangeOwnPassword(ctx, req);
    if (b === "activity" && method === "GET") return handleActivity(ctx, url);
    if (b === "classes" && method === "GET") {
      const rows = await db.selectDistinct({ className: students.className }).from(students).orderBy(students.className);
      const all = rows.map((r) => r.className);
      return json({ classes: ctx.classes ? all.filter((cl) => ctx.classes!.includes(cl)) : all });
    }
    if (b === "students") {
      if (!c) {
        if (method === "GET") return json({ students: await listStudents(ctx) });
        if (method === "POST") return handleAddStudent(ctx, req);
        if (method === "DELETE") return handleClearStudents(ctx, req);
      }
      if (c === "bulk" && !d && method === "POST") return handleBulkStudents(ctx, req);
      if (c === "import" && !d && method === "POST") return handleImportStudents(ctx, req);
      if (c && !d) {
        if (method === "PATCH") return handleUpdateStudent(ctx, c, req);
        if (method === "DELETE") return handleDeleteStudent(ctx, c);
      }
      if (c && d === "pin" && method === "POST") return handleResetPin(ctx, c, req);
      if (c && d === "unlock" && method === "POST") return handleUnlock(ctx, c);
      if (c && d === "signout" && method === "POST") return handleSignOutStudent(ctx, c);
    }
    if (b === "supervisors") {
      requireTeacher(ctx);
      if (!c && method === "GET") return json({ supervisors: await listSupervisors() });
      if (!c && method === "POST") return handleAddSupervisor(ctx, req);
      const id = Number(c);
      if (c && Number.isInteger(id)) {
        if (method === "PATCH") return handleUpdateSupervisor(ctx, id, req);
        if (method === "DELETE") return handleDeleteSupervisor(ctx, id);
      }
    }
  }
  return json({ error: "المسار غير موجود." }, 404);
}

export default async (req: Request, _context: Context) => {
  try {
    return await route(req);
  } catch (err) {
    if (err instanceof HttpError) return json({ error: err.message }, err.status);
    console.error("API error:", err);
    return json({ error: "حدث خطأ غير متوقع في الخادم، حاول مرة أخرى." }, 500);
  }
};

export const config: Config = {
  path: "/api/*",
};
