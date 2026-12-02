import {
  Args,
  Field,
  Int,
  Mutation,
  ObjectType,
  Parent,
  ResolveField,
  Resolver,
} from '@nestjs/graphql';

import { ActionForbidden, Throttle } from '../../base';
import { Admin } from '../common';
import { UserType } from '../user/types';
import { CurrentUser } from './session';
import { TwoFactorService } from './two-factor';

@ObjectType('TwoFactorStatus')
export class TwoFactorStatusType {
  @Field()
  enabled!: boolean;

  @Field(() => Date, { nullable: true })
  enabledAt!: Date | null;

  @Field(() => Int, { description: 'Unused recovery codes left' })
  recoveryCodesRemaining!: number;
}

@ObjectType('TwoFactorEnrollment')
export class TwoFactorEnrollmentType {
  @Field({ description: 'Base32 secret for manual entry' })
  secret!: string;

  @Field({ description: '`otpauth://` URI for a QR code' })
  uri!: string;
}

@Resolver(() => UserType)
export class TwoFactorResolver {
  constructor(private readonly twoFactor: TwoFactorService) {}

  @ResolveField(() => TwoFactorStatusType, {
    name: 'twoFactor',
    description: 'Two-factor authentication of the current user',
  })
  async twoFactorStatus(
    @CurrentUser() currentUser: CurrentUser,
    @Parent() user: UserType
  ): Promise<TwoFactorStatusType> {
    if (user.id !== currentUser.id) {
      throw new ActionForbidden();
    }
    return await this.twoFactor.status(currentUser.id);
  }

  @Throttle('strict')
  @Mutation(() => TwoFactorEnrollmentType, {
    description:
      'Start (or restart) two-factor enrolment. It is enforced only after `confirmTwoFactor`.',
  })
  async prepareTwoFactor(@CurrentUser() user: CurrentUser) {
    return await this.twoFactor.prepare(user.id);
  }

  @Throttle('strict')
  @Mutation(() => [String], {
    description:
      'Turn two-factor authentication on with a code from the new secret. Returns the recovery codes, shown once.',
  })
  async confirmTwoFactor(
    @CurrentUser() user: CurrentUser,
    @Args('code') code: string
  ) {
    return await this.twoFactor.confirm(user.id, code);
  }

  @Throttle('strict')
  @Mutation(() => Boolean, {
    description:
      'Turn two-factor authentication off. Needs a current code or a recovery code.',
  })
  async disableTwoFactor(
    @CurrentUser() user: CurrentUser,
    @Args('code') code: string
  ) {
    return await this.twoFactor.disable(user.id, code);
  }

  @Throttle('strict')
  @Mutation(() => [String], {
    description:
      'Replace all recovery codes. Needs a current authenticator code.',
  })
  async regenerateTwoFactorRecoveryCodes(
    @CurrentUser() user: CurrentUser,
    @Args('code') code: string
  ) {
    return await this.twoFactor.regenerateRecoveryCodes(user.id, code);
  }

  @Admin()
  @Mutation(() => Boolean, {
    description: "Remove a user's two-factor authentication (lost device)",
  })
  async resetUserTwoFactor(@Args('userId') userId: string) {
    return await this.twoFactor.reset(userId);
  }
}
