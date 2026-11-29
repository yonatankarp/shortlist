// A scan id is generated outside the domain, from a clock and randomness. This class keeps it apart from
// other strings.
export class ScanId {
  readonly value: string;

  private constructor(value: string) {
    this.value = value;
  }

  static of(value: string): ScanId {
    return new ScanId(value);
  }

  equals(other: ScanId): boolean {
    return this.value === other.value;
  }
}
