ALTER TABLE "ssh_certificates" DISABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "ssh_host_challenges" DISABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "ssh_krls" DISABLE ROW LEVEL SECURITY;--> statement-breakpoint
DROP TABLE "ssh_certificates" CASCADE;--> statement-breakpoint
DROP TABLE "ssh_host_challenges" CASCADE;--> statement-breakpoint
DROP TABLE "ssh_krls" CASCADE;--> statement-breakpoint
ALTER TABLE "ssh_cas" DROP CONSTRAINT "ssh_cas_slug_unique";--> statement-breakpoint
ALTER TABLE "ssh_host_groups" DROP CONSTRAINT "ssh_host_groups_ssh_ca_id_ssh_cas_id_fk";
--> statement-breakpoint
DROP INDEX "ssh_host_groups_ca_idx";--> statement-breakpoint
ALTER TABLE "ssh_cas" DROP COLUMN "slug";--> statement-breakpoint
ALTER TABLE "ssh_cas" DROP COLUMN "name";--> statement-breakpoint
ALTER TABLE "ssh_cas" DROP COLUMN "description";--> statement-breakpoint
ALTER TABLE "ssh_host_groups" DROP COLUMN "ssh_ca_id";--> statement-breakpoint
ALTER TABLE "ssh_host_groups" DROP COLUMN "user_ttl_default_seconds";--> statement-breakpoint
ALTER TABLE "ssh_host_groups" DROP COLUMN "user_ttl_max_seconds";--> statement-breakpoint
ALTER TABLE "ssh_host_groups" DROP COLUMN "host_ttl_seconds";--> statement-breakpoint
DROP TYPE "public"."ssh_certificate_kind";