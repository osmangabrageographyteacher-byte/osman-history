CREATE TABLE "activity_log" (
	"id" serial PRIMARY KEY,
	"student_id" text,
	"class_name" text,
	"type" text NOT NULL,
	"detail" text DEFAULT '' NOT NULL,
	"actor" text DEFAULT '' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "sessions" (
	"token_hash" text PRIMARY KEY,
	"kind" text NOT NULL,
	"subject_id" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "staff" (
	"id" serial PRIMARY KEY,
	"username" text NOT NULL UNIQUE,
	"display_name" text NOT NULL,
	"role" text NOT NULL,
	"password_hash" text NOT NULL,
	"active" boolean DEFAULT true NOT NULL,
	"can_edit_grades" boolean DEFAULT false NOT NULL,
	"failed_attempts" integer DEFAULT 0 NOT NULL,
	"locked_until" timestamp with time zone,
	"last_login_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "students" (
	"id" text PRIMARY KEY,
	"name" text NOT NULL,
	"class_name" text NOT NULL,
	"pin" text NOT NULL,
	"status" text DEFAULT 'active' NOT NULL,
	"coursework" integer DEFAULT 0 NOT NULL,
	"participation" integer DEFAULT 0 NOT NULL,
	"exams" integer DEFAULT 0 NOT NULL,
	"completed_lessons" jsonb DEFAULT '[]' NOT NULL,
	"completed_unit_exams" jsonb DEFAULT '[]' NOT NULL,
	"bloom_stats" jsonb DEFAULT '{}' NOT NULL,
	"answered_questions" jsonb DEFAULT '[]' NOT NULL,
	"note" text DEFAULT '' NOT NULL,
	"login_count" integer DEFAULT 0 NOT NULL,
	"failed_attempts" integer DEFAULT 0 NOT NULL,
	"locked_until" timestamp with time zone,
	"last_login_at" timestamp with time zone,
	"last_activity_at" timestamp with time zone,
	"pin_updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "supervisor_classes" (
	"staff_id" integer,
	"class_name" text,
	CONSTRAINT "supervisor_classes_pkey" PRIMARY KEY("staff_id","class_name")
);
--> statement-breakpoint
CREATE INDEX "activity_student_idx" ON "activity_log" ("student_id");--> statement-breakpoint
CREATE INDEX "activity_created_idx" ON "activity_log" ("created_at");--> statement-breakpoint
CREATE INDEX "sessions_subject_idx" ON "sessions" ("kind","subject_id");--> statement-breakpoint
CREATE INDEX "students_class_idx" ON "students" ("class_name");--> statement-breakpoint
ALTER TABLE "supervisor_classes" ADD CONSTRAINT "supervisor_classes_staff_id_staff_id_fkey" FOREIGN KEY ("staff_id") REFERENCES "staff"("id") ON DELETE CASCADE;