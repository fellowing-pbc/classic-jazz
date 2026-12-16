import { type RawAccountID } from "../coValues/account.js";
import { type AgentID, isAgentID } from "../ids.js";
import type { KeyID, SuiteSealerShortID } from "./crypto.js";

/**
 * A suite fixes how a key is sealed. `classic` is today's X25519 seal, which
 * every build opens. `xWing` is X25519 and ML-KEM-768 together. The numbers are
 * frozen in crates/cojson-core/FORMAT-V2.md.
 */
export const SEALING_SUITES = { classic: 0, xWing: 1 } as const;

export type SealingSuite = (typeof SEALING_SUITES)[keyof typeof SEALING_SUITES];

/** A suite whose records carry its number. Classic records carry none. */
export type NumberedSuite = Exclude<SealingSuite, 0>;

/** The numbered suites this build reads, newest first. */
export const NUMBERED_SUITES: readonly NumberedSuite[] = [SEALING_SUITES.xWing];

// Any suite's number, so a later suite's records keep the same rules here
// though this build can't open them.
const SUITE_NUMBER = "[1-9][0-9]{0,2}";
const SUITE_SEALER_FIELD = new RegExp(`^(sealer|groupSealer)_${SUITE_NUMBER}$`);
const INVITE_SUITE_SEALER_FIELD = new RegExp(
  `^sealerFor_${SUITE_NUMBER}_(.+)$`,
);
const SUITE_KEY_REVELATION_FIELD = new RegExp(
  `^(key_z[^_]+)_sealedFor_(${SUITE_NUMBER})_(.+)$`,
);

/** `sealer_<suite>` on an account, `groupSealer_<suite>` on a group. */
export function isSuiteSealerField(
  key: string,
): key is `sealer_${number}` | `groupSealer_${number}` {
  return SUITE_SEALER_FIELD.test(key);
}

/** `sealerFor_<suite>_<agent ID>`, an invite's key. */
export function isInviteSuiteSealerField(
  key: string,
): key is `sealerFor_${number}_${AgentID}` {
  return isAgentID(INVITE_SUITE_SEALER_FIELD.exec(key)?.[1]);
}

export type SuiteKeyRevelation = {
  keyID: KeyID;
  suite: number;
  recipient: RawAccountID | AgentID | SuiteSealerShortID;
};

/**
 * Splits `<key ID>_sealedFor_<suite>_<ID>`. A classic `<key ID>_sealedFor_<sealer ID>`
 * carries no suite, so it isn't one.
 */
export function parseSuiteKeyRevelationField(
  key: string,
): SuiteKeyRevelation | undefined {
  const match = SUITE_KEY_REVELATION_FIELD.exec(key);
  if (!match) {
    return undefined;
  }
  return {
    keyID: match[1] as KeyID,
    suite: Number(match[2]),
    recipient: match[3] as SuiteKeyRevelation["recipient"],
  };
}

export function isSuiteSealerShortID(
  recipient: string,
): recipient is SuiteSealerShortID {
  return recipient.startsWith("suiteSealer_z");
}
