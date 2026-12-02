import { Injectable } from '@nestjs/common';

import {
  Config,
  InvalidTwoFactorChallenge,
  TwoFactorAlreadyEnabled,
  TwoFactorLocked,
  TwoFactorNotEnabled,
  WrongTwoFactorCode,
} from '../../base';
import { BackendRuntimeProvider } from '../backend-runtime';
import type { NativeLoginResult, SessionIssueInput } from './session-issuer';

export interface TwoFactorStatus {
  enabled: boolean;
  enabledAt: Date | null;
  recoveryCodesRemaining: number;
}

export interface TwoFactorEnrollment {
  /** Base32 secret, for manual entry in an authenticator app. */
  secret: string;
  /** `otpauth://` URI, for a QR code. */
  uri: string;
}

const NativeErrors = {
  wrong_two_factor_code: () => new WrongTwoFactorCode(),
  two_factor_locked: () => new TwoFactorLocked(),
  invalid_two_factor_challenge: () => new InvalidTwoFactorChallenge(),
  two_factor_already_enabled: () => new TwoFactorAlreadyEnabled(),
  two_factor_not_enabled: () => new TwoFactorNotEnabled(),
} as const;

/**
 * TOTP second factor. The codes, secrets and lockouts live in the native
 * auth runtime; this service only maps its commands and errors.
 */
@Injectable()
export class TwoFactorService {
  constructor(
    private readonly runtime: BackendRuntimeProvider,
    private readonly config: Config
  ) {}

  async completeLogin(
    token: string,
    code: string,
    issue: SessionIssueInput
  ): Promise<NativeLoginResult> {
    return await this.execute<NativeLoginResult>({
      action: 'complete_two_factor_login',
      token,
      code,
      issue,
    });
  }

  async status(userId: string): Promise<TwoFactorStatus> {
    const status = await this.execute<
      Omit<TwoFactorStatus, 'enabledAt'> & { enabledAt: string | null }
    >({ action: 'two_factor_status', userId });
    return {
      ...status,
      enabledAt: status.enabledAt ? new Date(status.enabledAt) : null,
    };
  }

  async prepare(userId: string): Promise<TwoFactorEnrollment> {
    return await this.execute<TwoFactorEnrollment>({
      action: 'prepare_two_factor',
      userId,
      issuer:
        this.config.server.name ??
        (env.selfhosted ? 'AFFiNE Self-hosted' : 'AFFiNE Cloud'),
    });
  }

  async confirm(userId: string, code: string): Promise<string[]> {
    const { recoveryCodes } = await this.execute<{ recoveryCodes: string[] }>({
      action: 'confirm_two_factor',
      userId,
      code,
    });
    return recoveryCodes;
  }

  async disable(userId: string, code: string): Promise<boolean> {
    return await this.execute<boolean>({
      action: 'disable_two_factor',
      userId,
      code,
    });
  }

  async regenerateRecoveryCodes(
    userId: string,
    code: string
  ): Promise<string[]> {
    const { recoveryCodes } = await this.execute<{ recoveryCodes: string[] }>({
      action: 'regenerate_two_factor_recovery_codes',
      userId,
      code,
    });
    return recoveryCodes;
  }

  /** Removes a user's second factor without a code. For administrators. */
  async reset(userId: string): Promise<boolean> {
    return await this.execute<boolean>({
      action: 'reset_two_factor',
      userId,
    });
  }

  private async execute<T>(command: Record<string, unknown>): Promise<T> {
    try {
      return await this.runtime.executeAuthSessionCommandV1<T>(command);
    } catch (error) {
      const message = String(error);
      for (const [code, create] of Object.entries(NativeErrors)) {
        if (message.includes(code)) {
          throw create();
        }
      }
      throw error;
    }
  }
}
