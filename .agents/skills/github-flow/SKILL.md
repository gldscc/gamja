---
name: github-flow
description: Manage Gamja repository branches, commits, pushes, and pull requests using GitHub Flow. Use for GitHub repository work and PR preparation, creation, or updates.
---

# Gamja GitHub Flow

작업은 현재 저장소의 기본 브랜치를 기준으로 목적별 브랜치에서 진행하고 PR로 통합한다. Git worktree를 만들거나 사용하지 않는다. 브랜치 이름은 `feat/`, `fix/`, `refactor/`, `docs/`, `chore/` 중 목적에 맞는 접두사와 간결한 설명을 사용한다.

1. 작업 전 현재 브랜치, 원격 기본 브랜치, 변경 사항과 관련 PR을 확인한다. 기존 브랜치와 사용자 변경 사항을 보존하고 요청 범위의 변경만 커밋한다. 변경 사항 때문에 안전하게 브랜치를 전환할 수 없다면 임의로 stash·reset·삭제하지 말고 상황을 알린다.
2. 기본 브랜치의 최신 상태에서 목적별 브랜치를 만들거나 해당 작업의 기존 브랜치를 이어 사용한다. 직접 기본 브랜치에 커밋하거나 푸시하지 않는다.
3. 변경 범위와 실제 검증 결과를 확인하고, 요청과 상위 지침에 맞춰 커밋·푸시·PR을 진행한다. 사용자가 테스트를 생략하라고 했다면 실행하지 않고 미검증으로 기록한다.
4. `.github/pull_request_template.md`를 사용해 PR 제목과 본문을 한국어로 작성한다. 문제의 근거와 변경 전후 동작, 구현 방식, 소유권 경계와 관련 검증 결과를 구체적으로 기술한다. 마지막 체크리스트는 실제 확인한 항목만 표시하고 해당하지 않거나 확인하지 못한 항목은 이유를 적는다. 수행하지 않은 검증을 성공으로 쓰지 않는다.
5. 추가 커밋을 푸시하면 PR 제목과 본문을 최종 변경 내용에 맞춰 갱신한다. 병합, 강제 푸시, 브랜치 삭제 등은 해당 작업에 대한 사용자 지시와 현재 권한을 따른다.
