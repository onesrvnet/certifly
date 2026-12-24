ALTER TABLE "ssh_sessions" ADD COLUMN "client_key_exchange" text;--> statement-breakpoint
ALTER TABLE "ssh_sessions" ADD COLUMN "host_key_exchange" text;