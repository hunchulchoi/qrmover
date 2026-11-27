# QR Mover

PC 화면에 파일을 QR 애니메이션으로 띄우고, 폰 카메라로 읽어 저장한다. 네트워크/USB 불필요.

## 사용법

1. **폰**: `dist/receiver.html` 을 HTTPS 주소로 연다 → `카메라 시작`
2. **PC(Windows)**: `dist/sender.html` 더블클릭 → 파일 선택 (설치/서버/인터넷 불필요)
3. QR 을 폰 화면 네모 안에 맞춘다 → 진행률 100% → `저장` (iOS 는 `공유/파일에 저장`)

## 수신 페이지 호스팅

브라우저 카메라는 HTTPS 에서만 허용된다. 두 가지 방식:

### A. 서버 + MinIO 자동 저장 (`server.js`)

수신 완료 시 파일을 MinIO 버킷에 자동 업로드. MinIO 키는 서버에만 있고 폰은 서버로만 통신.

```
cp .env.example .env   # MinIO 접속 정보 + UPLOAD_TOKEN 설정
npm install && npm start
```

- `GET /` 수신 페이지, `GET /sender.html` 송신 페이지
- `PUT /api/upload?name=<파일명>` (헤더 `X-Upload-Token`, `X-Content-SHA256`) → `<bucket>/[UPLOAD_PREFIX/]YYYY-MM-DD/HHmmss-rand-<파일명>`
- 서버가 스트리밍 중 SHA-256 재계산 → 불일치면 객체 삭제 후 422. 일치하면 객체 메타데이터 `sha256` 에 저장
- 폰은 처음 한 번 토큰 입력 → 기기에 저장. 틀리면 다시 물어봄
- HTTPS 는 앞단(Cloudflare Tunnel, 리버스 프록시)에서 처리. `docker build -t qrmover .`
- **`UPLOAD_TOKEN` 을 비우면 누구나 업로드 가능** — 공개 배포 시 반드시 설정

### B. 정적 호스팅만 (저장은 폰에)

`dist/receiver.html` 한 파일을 GitHub Pages / Cloudflare Pages 등에 업로드.
`api/config` 가 없으면 업로드 기능은 자동으로 꺼지고 폰 저장만 한다.

## 속도 / 설정

| 설정 | 기본 | 설명 |
|---|---|---|
| QR 1장당 데이터량 | 700 B | 못 읽으면 300~500, 잘 읽히면 900~1200 |
| 속도 | 8 장/초 | 폰 스캔 속도에 맞춰 조절. 놓친 프레임은 자동 복구 |
| 오류 정정 | L | 화면 반사/모아레 심하면 M |

기본값 기준 약 5 KB/s (압축 전 기준은 더 빠를 수 있음). 수백 KB~수 MB 용도.

## 동작 원리

- 파일 → gzip (효과 있을 때만) → `[meta JSON][payload]` blob → 700B 블록 K개
- 처음 K장은 원본 블록, 이후 랜덤 XOR 조합 블록을 무한 생성 (random linear fountain code)
  - K ≤ 128: 블록마다 1/2 확률 포함, K > 128: 48~79개 블록 조합
- 수신은 GF(2) 가우스 소거 → 놓친 프레임과 무관하게 약 K~K+2 장만 받으면 복원
  (도중 합류해 원본 블록을 전부 놓쳐도 동일)
- 패킷 = 16B 헤더(fileId, 길이, seed) + 블록 → base45 → QR 영숫자 모드 (바이트 모드 대비 오버헤드 3%, 모든 스캐너에서 손실 없음)
- 수신: Android Chrome 은 네이티브 `BarcodeDetector`, 그 외(iOS) jsQR
- 무결성: 송신이 원본 SHA-256 을 메타에 포함 → 수신이 복원 후 비교, 화면에 해시 표시
  (Windows 에서 `certutil -hashfile <파일> SHA256` 로 대조 가능)

## 개발

```
npm install
npm test       # base45 / fountain / QR 왕복 테스트
npm run build  # src/ → dist/ (라이브러리 인라인, 단일 HTML)
npm start      # server.js (.env 로드)
```

참고: qrcode-generator 의 QR 버전 23 출력은 jsQR 로 디코드되지 않아 `makeQR` 에서 건너뛴다.
