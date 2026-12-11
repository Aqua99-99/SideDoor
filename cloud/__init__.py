"""클라우드 상관 모듈 — 합성 CloudTrail/GuardDuty 로그와 점검 결과 연관.

실제 AWS 계정은 사용하지 않는다. 모든 로그는 합성 데이터다.
- synth.py: 합성 CloudTrail 이벤트 + GuardDuty 형식 finding 생성
- correlate.py: 로그를 파싱해 PerimeterProof 점검 결과(PP 룰)와 연관
"""
