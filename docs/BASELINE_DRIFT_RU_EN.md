# Проверка расхождения с базовым коммитом / Checking for baseline drift

[Русский](#ru) · [English](#en)

## RU

**Можно ли перенести прежний PASS на текущий HEAD?** Если закреплённый коммит и вершина проверяемой ветки различаются, зафиксируйте `HOLD_BASELINE_DRIFT`. Сохраните прежний результат вместе с его исходной версией.

### Как проверить

1. Найдите полный SHA коммита, для которого зафиксирована исходная оценка.
2. Уточните репозиторий и целевую ветку. Для проверки `main` прочитайте полный SHA её текущей вершины на сервере и запишите время наблюдения. Локальный `HEAD` может указывать на другую ветку.
3. Сравните оба SHA целиком. Даже если содержимое проверяемого файла совпадает, у коммитов могут быть разные SHA.

| Наблюдение | Что можно заключить |
| --- | --- |
| SHA различаются | `HOLD_BASELINE_DRIFT`. Опишите изменения и заново оцените, какие выводы подтверждены для новой версии. |
| SHA совпадают | База совпала. Уточните объём, среду и дату прежней проверки. |
| Один из SHA неизвестен | Сравнение не завершено. Получите недостающий SHA до вывода о совпадении или расхождении. |

### Вымышленный пример

Версии **A** и **B** — условные обозначения. В изолированной временной среде (scratch) форматировщик отчётов версии A верно обработал пустую таблицу и таблицу с одной строкой. Позже ветка перешла на B. Изменился только текст справки.

- **Исторический результат.** Оба примера прошли на A в указанной среде. Данных о проверке B в системе непрерывной интеграции (CI) нет.
- **Текущая ветка.** A и B различаются. Решение по привязке к базе — `HOLD_BASELINE_DRIFT`.
- **Работающая система.** Какая сборка запущена и как она обрабатывает эти таблицы, пока неизвестно. Для такого вывода нужны сведения о версии в целевой среде и наблюдение её поведения с отметкой времени.

Перед пересмотром ещё раз получите SHA вершины ветки, оцените доказательства для этой версии и укажите, какие проверки нужно повторить. Изменение базы и повторную проверку согласуйте отдельно. Совпадение SHA само по себе не даёт разрешения на слияние или развёртывание.

## EN

**Does an earlier PASS carry over to the current HEAD?** If the pinned commit and the tip of the target branch differ, record `HOLD_BASELINE_DRIFT`. Keep the earlier result attached to its original revision.

### How to check

1. Find the full commit SHA pinned by the original assessment.
2. Identify the repository and target branch. For a check of `main`, read its full tip SHA from the remote and record the observation time. Your local `HEAD` may point to another branch.
3. Compare the full SHAs. Two commits can have different SHAs even when the file under review has identical contents.

| Observation | Supported conclusion |
| --- | --- |
| The SHAs differ | `HOLD_BASELINE_DRIFT`. Describe the changes and reassess which claims the new revision supports. |
| The SHAs match | The baseline matches. Check the scope, environment and date of the evidence separately. |
| A SHA is unknown | The comparison is incomplete. Obtain the missing SHA before declaring a match or drift. |

### Fictional example

**A** and **B** are labels for two imaginary revisions. In a temporary, isolated scratch environment, a report formatter at A handled an empty table and a single-row table correctly. The branch later moved to B. Only the help text changed.

- **Historical result.** Both examples passed at A in that environment. There is no evidence of a continuous integration (CI) run at B.
- **Current branch.** A and B differ. The baseline decision is `HOLD_BASELINE_DRIFT`.
- **Running system.** The deployed build and its behavior on these tables remain unknown. To establish current behavior, identify the build in the target environment and record what it did and when.

For reassessment, read the branch tip again, evaluate the evidence for that revision and identify which checks need repeating. Obtain separate authorization to change the baseline and repeat validation. A SHA match alone grants no permission to merge or deploy.

## Открытые источники / Public sources

- [Правило при смене базы / Baseline drift rule](canon/TRIAXIS_CANON_PROFILE_R1.md#baseline-drift)
- [Границы полномочий / Authority limits](canon/TRIAXIS_CANON_PROFILE_R1.md#hard-boundaries)
- [Границы проверки в одной среде / Scope of a single-host check](../README.md#v318-single-host-multi-process-conformance)
