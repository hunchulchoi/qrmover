# QR Mover

PC 화면에 파일을 QR 애니메이션으로 띄우고, 폰 카메라로 읽어 저장한다. 네트워크/USB 불필요.

## 사용법

1. **폰**: `dist/receiver.html` 을 HTTPS 주소로 연다 → `카메라 시작`
2. **PC(Windows)**: `dist/sender.html` 더블클릭 → 파일 선택 (설치/서버/인터넷 불필요)
3. QR 을 폰 화면 네모 안에 맞춘다 → 진행률 100% → `저장` (iOS 는 `공유/파일에 저장`)

## 수신 페이지 호스팅

브라우저 카메라는 HTTPS 에서만 허용되므로 `receiver.html` 한 파일을 정적 호스팅에 올린다.
서버 로직 없음, 데이터는 서버를 거치지 않는다.

- GitHub Pages / Cloudflare Pages / Netlify Drop 등에 `dist/receiver.html` 업로드
- 한 번 열어두면 이후 오프라인에서도 캐시된 페이지로 동작 가능 (브라우저 캐시 의존)

## 속도 / 설정

| 설정 | 기본 | 설명 |
|---|---|---|
| QR 1장당 데이터량 | 700 B | 못 읽으면 300~500, 잘 읽히면 900~1200 |
| 속도 | 8 장/초 | 폰 스캔 속도에 맞춰 조절. 놓친 프레임은 자동 복구 |
| 오류 정정 | L | 화면 반사/모아레 심하면 M |

기본값 기준 약 5 KB/s (압축 전 기준은 더 빠를 수 있음). 수백 KB~수 MB 용도.

## 동작 원리

- 파일 → gzip (효과 있을 때만) → `[meta JSON][payload]` blob → 700B 블록 K개
- 처음 K장은 원본 블록, 이후 LT fountain code 조합 블록을 무한 생성
  → 어느 프레임을 놓쳐도 약 1.1~1.3K 장만 받으면 복원
- 패킷 = 16B 헤더(fileId, 길이, seed) + 블록 → base45 → QR 영숫자 모드 (바이트 모드 대비 오버헤드 3%, 모든 스캐너에서 손실 없음)
- 수신: Android Chrome 은 네이티브 `BarcodeDetector`, 그 외(iOS) jsQR. 완료 후 CRC32 검증

## 개발

```
npm install
npm test       # base45 / fountain / QR 왕복 테스트
npm run build  # src/ → dist/ (라이브러리 인라인, 단일 HTML)
```

참고: qrcode-generator 의 QR 버전 23 출력은 jsQR 로 디코드되지 않아 `makeQR` 에서 건너뛴다.
