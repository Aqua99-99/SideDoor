# 사이드도어(SideDoor) PDF용 한글 폰트 (B단계)

## 왜 필요한가

보고서 PDF 내보내기는 reportlab으로 만드는데, reportlab은 한글을
그리려면 한글 글리프가 있는 TTF 폰트가 필요하다. 이 VM의 시스템 폰트인
Noto Sans CJK는 OpenType/CFF(.ttc)라 reportlab의 TTFont이 읽지 못한다
(`postscript outlines are not supported` 오류). 그래서 Noto Sans KR
가변 TTF를 받아 Regular(400)/Bold(700) 정적 TTF로 만들고, 한글 음절·
자모·ASCII·일반 문장부호만 남겨 서브셋으로 잘라 리포에 내장했다.
PDF 생성은 이 내장 폰트만 쓰므로 오프라인에서 동작하고, 외부 폰트 CDN을
쓰지 않는다.

## 파일

- `app/fonts/NotoSansKR-Regular.ttf` (약 2.8MB, 서브셋)
- `app/fonts/NotoSansKR-Bold.ttf` (약 2.8MB, 서브셋)
- 원본: Noto Sans KR 가변 폰트 (SIL Open Font License 1.1,
  https://github.com/google/fonts — `ofl/notosanskr/NotoSansKR[wght].ttf`)
- 서브셋 범위: ASCII, Latin-1, 일반 문장부호, 한글 자모(U+1100–11FF,
  U+3130–318F), 한글 음절(U+AC00–D7A3), 전각 문자. 현대 한글 음절은
  전부 포함되므로 보고서의 한국어 텍스트가 깨지지 않는다.

## 다시 만드는 방법

```bash
# 1) 원본 가변 폰트 받기 (인터넷 필요, 1회만)
curl -sL -o /tmp/NotoSansKR.ttf \
  "https://github.com/google/fonts/raw/main/ofl/notosanskr/NotoSansKR%5Bwght%5D.ttf"
# 2) 서브셋 생성 (fonttools 필요 — 런타임 의존성이 아니라 빌드용이다)
.venv/bin/pip install fonttools
.venv/bin/python scripts/subset_font.py /tmp/NotoSansKR.ttf
```

## 폰트가 없을 때

`scanner/pdf_report.py`는 폰트 파일이 없으면 `RuntimeError`를 낸다.
`/api/export?format=pdf`는 이때 500을 반환하고, 원인은 이 문서에 적혀 있다.
JSON/Markdown 내보내기는 폰트와 무관하게 동작한다.
