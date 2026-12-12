"""PDF용 한글 폰트 준비 스크립트 (빌드 시 1회 실행, 런타임 의존성 아님).

출처: Noto Sans KR 가변 폰트 (OFL, https://github.com/google/fonts — ofl/notosanskr)
1) 가변 폰트를 Regular(400)/Bold(700) 정적 TTF로 인스턴스화하고,
2) 한글 음절·자모·ASCII·일반 문장부호만 남겨 서브셋으로 잘라
   app/fonts/ 에 저장한다. PDF 생성은 이 내장 폰트만 써서 오프라인 동작한다.
사용법: .venv/bin/python scripts/subset_font.py /tmp/NotoSansKR.ttf
"""
import sys
from pathlib import Path
from fontTools import subset
from fontTools.varLib.instancer import instantiateVariableFont

SRC = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/NotoSansKR.ttf")
OUT = Path(__file__).resolve().parents[1] / "app" / "fonts"
OUT.mkdir(parents=True, exist_ok=True)

UNICODES = (
    "U+0020-007E,U+00A0-00FF,U+2000-206F,U+20AC,U+2190-2193,U+25A0-25CF,"
    "U+3000-303F,U+1100-11FF,U+3130-318F,U+AC00-D7A3,U+FF01-FF5E,U+2018-201F"
)

for weight, name in ((400, "NotoSansKR-Regular"), (700, "NotoSansKR-Bold")):
    from fontTools.ttLib import TTFont
    font = TTFont(str(SRC))
    instantiateVariableFont(font, {"wght": weight}, inplace=True)
    tmp = OUT / f".tmp-{name}.ttf"
    font.save(str(tmp))
    opts = subset.Options()
    opts.flavor = None
    sub = subset.Subsetter(options=opts)
    sub.populate(unicodes=[subset.parse_unicodes(u) for u in UNICODES.split(",") for _ in [0]][0:0] or subset.parse_unicodes(UNICODES))
    sub.subset(font)
    out_path = OUT / f"{name}.ttf"
    font.save(str(out_path))
    tmp.unlink(missing_ok=True)
    print(f"{out_path.name}: {out_path.stat().st_size} bytes")
