import type { CompatibilityEntry } from "./types";

export const compatibilityCatalog: readonly CompatibilityEntry[] = [
  {
    id: "debian-arm64",
    name: "Debian 13 / glibc 패키지",
    detail: "APT 의존성과 서명이 검증된 ARM64 패키지",
    architecture: "native arm64",
    support: "native",
  },
  {
    id: "linux-elf",
    name: "일반 Linux ELF",
    detail: "동일 ABI와 사용 가능한 공유 라이브러리가 필요",
    architecture: "native arm64",
    support: "native",
  },
  {
    id: "translated-x64",
    name: "선별된 x86_64 CLI",
    detail: "호스트가 허용한 Rosetta 경로에서만 실행",
    architecture: "optional x86_64",
    support: "conditional",
  },
];

