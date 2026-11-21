# Gamja

## GitHub 협업

- 저장소 변경은 GitHub Flow에 따라 기본 브랜치에서 목적별 브랜치를 만들고 PR로 통합한다. Git worktree는 사용하지 않는다. GitHub 작업은 [GitHub Flow 규칙](.agents/skills/github-flow/SKILL.md)을 따른다.
- PR 제목과 본문은 한국어로 작성한다. [PR 템플릿](.github/pull_request_template.md)의 왜·무엇을·어떻게와 검증 항목에 실제 근거와 미검증 사항을 적고 최종 변경 범위에 맞게 유지한다.

## 코드와 검증

- 변경 전에 책임의 소유 컴포넌트와 경계 계약을 확인한다. 공통 계약은 `crates/contracts`, 저장 형식과 영속 I/O는 `crates/volume`, Pool은 `crates/pool`, 프로토콜 어댑터는 각 프로토콜 크레이트, CSI Controller·Node는 `apps/block-csi`가 소유한다. `apps/gamja`는 배포 단위의 설정과 조합을 소유한다. 사용자 배포 파일은 `deploy`, 개발 명령은 `.config`, 재현 시험과 계측은 `dev`에 둔다.
- 다른 컴포넌트의 내부 상태를 직접 수정하거나 권위를 복제하지 않는다. 경계를 넘는 변경은 명시적 계약과 소비자를 함께 갱신한다. 파일과 폴더는 실제 기능의 소유자를 나타내고, 상위 모듈은 조합을 맡는다.
- 쓰기 승인, FLUSH, writer 차단, 장애 복구의 계약을 변경할 때는 승인 순서와 재시작 후 결과를 함께 검증한다. 검증에 사용한 배포 조건과 측정값은 재현할 수 있게 기록한다.
- 개발 도구와 작업 명령은 [.mise.toml](.mise.toml)과 [.config/checks](.config/checks/README.md)를 따른다. 변경한 컴포넌트의 빌드·테스트·검사를 실행한다. 배포 설정은 `mise run check deploy`로 렌더링과 native 설정을 확인한다. 로컬 시험은 자원 상한을 둔 소규모 환경에서 실행하고, 시험용 컨테이너·네트워크·볼륨·임시 자격 증명을 정리한다.
