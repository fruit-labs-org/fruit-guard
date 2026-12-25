import { homedir } from 'node:os';
import { join } from 'node:path';
/** Backups, tool fingerprints and the event log live here. Nothing else on the computer is written. */
export const homeDir = () => process.env.FRUIT_GUARD_HOME || join(homedir(), '.fruit-guard');
