ALTER TABLE "ssh_cas" ADD COLUMN "activated_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "ssh_hosts" ADD COLUMN "system_accounts" text[] DEFAULT '{}' NOT NULL;