-- CreateTable
CREATE TABLE "user_two_factors" (
    "user_id" VARCHAR NOT NULL,
    "totp_secret" VARCHAR NOT NULL,
    "enabled_at" TIMESTAMPTZ(3),
    "last_used_step" BIGINT,
    "failed_attempts" INTEGER NOT NULL DEFAULT 0,
    "locked_until" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "user_two_factors_pkey" PRIMARY KEY ("user_id")
);

-- CreateTable
CREATE TABLE "user_two_factor_recovery_codes" (
    "user_id" VARCHAR NOT NULL,
    "code_hash" VARCHAR NOT NULL,
    "used_at" TIMESTAMPTZ(3),
    "created_at" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "user_two_factor_recovery_codes_pkey" PRIMARY KEY ("user_id","code_hash")
);

-- AddForeignKey
ALTER TABLE "user_two_factors" ADD CONSTRAINT "user_two_factors_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "user_two_factor_recovery_codes" ADD CONSTRAINT "user_two_factor_recovery_codes_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "user_two_factors"("user_id") ON DELETE CASCADE ON UPDATE CASCADE;
