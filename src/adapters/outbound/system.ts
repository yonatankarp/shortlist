import { randomUUIDv7 } from "node:crypto";
import type { IdGenerator } from "../../application/ports.ts";
import { ScanId } from "../../domain/scan-id.ts";

export const uuidV7Ids: IdGenerator = Object.freeze({ next: () => ScanId.of(randomUUIDv7()) });
