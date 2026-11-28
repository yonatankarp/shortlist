export class InvalidScanId extends Error {}

// RFC 9562 UUIDv7: 48-bit millisecond timestamp, version nibble 7, variant 10xx, random rest.
const UUID_V7 = /^[\da-f]{8}-[\da-f]{4}-7[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i;

// Ids sort by creation time and cannot be guessed from one another. The domain only validates them;
// generating one needs a clock and randomness, which live outside the domain.
export class ScanId {
  readonly value: string;

  private constructor(value: string) {
    this.value = value;
  }

  static of(value: string): ScanId {
    if (!UUID_V7.test(value)) throw new InvalidScanId("A scan id must be a UUIDv7.");
    return new ScanId(value.toLowerCase());
  }

  equals(other: ScanId): boolean {
    return this.value === other.value;
  }
}
