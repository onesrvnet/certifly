CREATE TYPE "public"."ssh_session_status" AS ENUM('pending', 'approved', 'denied', 'active', 'ended');--> statement-breakpoint
ALTER TYPE "public"."actor_type" ADD VALUE 'ssh_gateway';--> statement-breakpoint
CREATE TABLE "ssh_gateways" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"public_host" text NOT NULL,
	"public_port" integer NOT NULL,
	"source_addresses" text[] NOT NULL,
	"setup_token_hash" text,
	"setup_token_expires_at" timestamp with time zone,
	"setup_token_used_at" timestamp with time zone,
	"public_key" text,
	"host_public_key" text,
	"version" text,
	"last_statement_at" timestamp with time zone,
	"access_token_hash" text,
	"access_token_expires_at" timestamp with time zone,
	"last_seen_at" timestamp with time zone,
	"created_by_user_id" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "ssh_gateways_setup_token_hash_unique" UNIQUE("setup_token_hash"),
	CONSTRAINT "ssh_gateways_access_token_hash_unique" UNIQUE("access_token_hash")
);
--> statement-breakpoint
CREATE TABLE "ssh_sessions" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"gateway_id" uuid,
	"gateway_name" text NOT NULL,
	"user_id" uuid,
	"host_id" uuid,
	"host_name" text NOT NULL,
	"host_group_id" uuid,
	"login" text NOT NULL,
	"public_key" text NOT NULL,
	"fingerprint" text NOT NULL,
	"source_ip" text NOT NULL,
	"client_version" text,
	"status" "ssh_session_status" DEFAULT 'pending' NOT NULL,
	"user_code" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"approved_at" timestamp with time zone,
	"approved_by_session_id" uuid,
	"recorded" boolean DEFAULT false NOT NULL,
	"certificate_serial" text,
	"started_at" timestamp with time zone,
	"end_requested_at" timestamp with time zone,
	"ended_at" timestamp with time zone,
	"end_reason" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "ssh_user_keys" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"name" text NOT NULL,
	"public_key" text NOT NULL,
	"fingerprint" text NOT NULL,
	"last_used_at" timestamp with time zone,
	"revoked_at" timestamp with time zone,
	"revoked_by_user_id" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "ssh_host_groups" ADD COLUMN "gateway_id" uuid;--> statement-breakpoint
ALTER TABLE "ssh_host_groups" ADD COLUMN "approval_ttl_seconds" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "ssh_host_groups" ADD COLUMN "record_sessions" boolean DEFAULT true NOT NULL;--> statement-breakpoint
ALTER TABLE "ssh_hosts" ADD COLUMN "address" text;--> statement-breakpoint
ALTER TABLE "ssh_hosts" ADD COLUMN "port" integer DEFAULT 22 NOT NULL;--> statement-breakpoint
ALTER TABLE "ssh_hosts" ADD COLUMN "record_sessions" boolean;--> statement-breakpoint
ALTER TABLE "ssh_gateways" ADD CONSTRAINT "ssh_gateways_created_by_user_id_users_id_fk" FOREIGN KEY ("created_by_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ssh_sessions" ADD CONSTRAINT "ssh_sessions_gateway_id_ssh_gateways_id_fk" FOREIGN KEY ("gateway_id") REFERENCES "public"."ssh_gateways"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ssh_sessions" ADD CONSTRAINT "ssh_sessions_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ssh_sessions" ADD CONSTRAINT "ssh_sessions_host_id_ssh_hosts_id_fk" FOREIGN KEY ("host_id") REFERENCES "public"."ssh_hosts"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ssh_sessions" ADD CONSTRAINT "ssh_sessions_host_group_id_ssh_host_groups_id_fk" FOREIGN KEY ("host_group_id") REFERENCES "public"."ssh_host_groups"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ssh_user_keys" ADD CONSTRAINT "ssh_user_keys_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ssh_user_keys" ADD CONSTRAINT "ssh_user_keys_revoked_by_user_id_users_id_fk" FOREIGN KEY ("revoked_by_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "ssh_gateways_name_lower_idx" ON "ssh_gateways" USING btree (lower("name"));--> statement-breakpoint
CREATE INDEX "ssh_sessions_created_idx" ON "ssh_sessions" USING btree ("created_at","id");--> statement-breakpoint
CREATE INDEX "ssh_sessions_user_idx" ON "ssh_sessions" USING btree ("user_id","created_at");--> statement-breakpoint
CREATE INDEX "ssh_sessions_host_idx" ON "ssh_sessions" USING btree ("host_id","created_at");--> statement-breakpoint
CREATE INDEX "ssh_sessions_gateway_idx" ON "ssh_sessions" USING btree ("gateway_id","status");--> statement-breakpoint
CREATE UNIQUE INDEX "ssh_user_keys_fingerprint_idx" ON "ssh_user_keys" USING btree ("fingerprint");--> statement-breakpoint
CREATE INDEX "ssh_user_keys_user_idx" ON "ssh_user_keys" USING btree ("user_id","created_at");--> statement-breakpoint
ALTER TABLE "ssh_host_groups" ADD CONSTRAINT "ssh_host_groups_gateway_id_ssh_gateways_id_fk" FOREIGN KEY ("gateway_id") REFERENCES "public"."ssh_gateways"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "ssh_host_groups_gateway_idx" ON "ssh_host_groups" USING btree ("gateway_id");