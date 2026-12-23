CREATE TABLE "ssh_recordings" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"session_id" uuid NOT NULL,
	"file_bytes" bigint DEFAULT 0 NOT NULL,
	"chunk_count" integer DEFAULT 0 NOT NULL,
	"kek_id" text NOT NULL,
	"wrapped_dek" "bytea" NOT NULL,
	"dek_iv" "bytea" NOT NULL,
	"dek_tag" "bytea" NOT NULL,
	"finished_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "ssh_recordings" ADD CONSTRAINT "ssh_recordings_session_id_ssh_sessions_id_fk" FOREIGN KEY ("session_id") REFERENCES "public"."ssh_sessions"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "ssh_recordings_session_idx" ON "ssh_recordings" USING btree ("session_id","created_at");--> statement-breakpoint
CREATE INDEX "ssh_recordings_created_idx" ON "ssh_recordings" USING btree ("created_at");--> statement-breakpoint
CREATE INDEX "ssh_recordings_kek_idx" ON "ssh_recordings" USING btree ("kek_id");