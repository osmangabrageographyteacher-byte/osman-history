import {
  pgTable,
  serial,
  text,
  integer,
  boolean,
  timestamp,
  jsonb,
  primaryKey,
  index,
} from "drizzle-orm/pg-core";

// Teacher and class supervisors who can sign in to the staff dashboard.
export const staff = pgTable("staff", {
  id: serial().primaryKey(),
  username: text().notNull().unique(),
  displayName: text("display_name").notNull(),
  role: text().notNull(), // 'teacher' | 'supervisor'
  passwordHash: text("password_hash").notNull(),
  active: boolean().notNull().default(true),
  canEditGrades: boolean("can_edit_grades").notNull().default(false),
  failedAttempts: integer("failed_attempts").notNull().default(0),
  lockedUntil: timestamp("locked_until", { withTimezone: true }),
  lastLoginAt: timestamp("last_login_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

// Classes each supervisor is responsible for.
export const supervisorClasses = pgTable(
  "supervisor_classes",
  {
    staffId: integer("staff_id")
      .notNull()
      .references(() => staff.id, { onDelete: "cascade" }),
    className: text("class_name").notNull(),
  },
  (t) => [primaryKey({ columns: [t.staffId, t.className] })],
);

export const students = pgTable(
  "students",
  {
    id: text().primaryKey(),
    name: text().notNull(),
    className: text("class_name").notNull(),
    pin: text().notNull(),
    status: text().notNull().default("active"), // 'active' | 'suspended'
    coursework: integer().notNull().default(0),
    participation: integer().notNull().default(0),
    exams: integer().notNull().default(0),
    completedLessons: jsonb("completed_lessons").$type<number[]>().notNull().default([]),
    completedUnitExams: jsonb("completed_unit_exams").$type<number[]>().notNull().default([]),
    bloomStats: jsonb("bloom_stats")
      .$type<Record<string, { correct: number; total: number }>>()
      .notNull()
      .default({}),
    answeredQuestions: jsonb("answered_questions").$type<string[]>().notNull().default([]),
    note: text().notNull().default(""),
    loginCount: integer("login_count").notNull().default(0),
    failedAttempts: integer("failed_attempts").notNull().default(0),
    lockedUntil: timestamp("locked_until", { withTimezone: true }),
    lastLoginAt: timestamp("last_login_at", { withTimezone: true }),
    lastActivityAt: timestamp("last_activity_at", { withTimezone: true }),
    pinUpdatedAt: timestamp("pin_updated_at", { withTimezone: true }).notNull().defaultNow(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index("students_class_idx").on(t.className)],
);

export const sessions = pgTable(
  "sessions",
  {
    tokenHash: text("token_hash").primaryKey(),
    kind: text().notNull(), // 'staff' | 'student'
    subjectId: text("subject_id").notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index("sessions_subject_idx").on(t.kind, t.subjectId)],
);

// Audit trail of student account activity and staff actions on student accounts.
export const activityLog = pgTable(
  "activity_log",
  {
    id: serial().primaryKey(),
    studentId: text("student_id"),
    className: text("class_name"),
    type: text().notNull(),
    detail: text().notNull().default(""),
    actor: text().notNull().default(""),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index("activity_student_idx").on(t.studentId),
    index("activity_created_idx").on(t.createdAt),
  ],
);
