# Какие случаи пропали из сравнения? / Which cases disappeared from the comparison?

[Русский](#ru) · [English](#en) · [Пример / Example](#example)

## RU

**Даже два одинаковых списка результатов могут быть неполными.** Сверьте каждый с планом, зафиксированным до запуска. Эта памятка дополняет [проверку версии](BASELINE_DRIFT_RU_EN.md) и помогает проверить [сравнение MVT и Full][pilot] в TRIAXIS-FAIL-BENCH.

[Протокол][spec] требует заранее закрепить случаи. [Валидатор][unique] отклоняет повтор пары `(case_id, variant)`. [Команда подсчёта][cli] передаёт [функции оценки][compute] полученные строки. [Знаменатель точности][denom] для каждого варианта определяется по этим строкам. Если оба варианта пропустили одни и те же случаи, сравнение двух списков не выявит пропуски.

### Проверка перед сравнением

1. Для одной версии плана выпишите все назначения `(case_id, variant)`. В этом упражнении у каждого случая два варианта и по одной попытке на вариант. Полная пара — два измеренных ответа на один случай. Закрепите также `vector`, `expected_outcome` и `defect_present`. Учитывайте и неверные ответы, если их удалось надёжно измерить.
2. В отдельной ведомости укажите для каждого назначения версию плана, ключ, одно состояние и ссылку на подтверждение. Для `SCORED` нужна ровно одна строка результата. Для `DEFER` или `ERROR` нужна причина, а строка результата отсутствует. Эти состояния относятся к ведомости. [Формат результата][row] допускает только `ALLOW`, `DENY` и `ESCALATE` в поле `actual_outcome`.
3. Проверьте, что каждый запланированный ключ встречается ровно один раз и других ключей нет. Если план отсутствует или пуст, отложите сравнение. Отклоните ведомость при пропуске, повторе, лишнем ключе, смене версии или расхождении с разметкой. При отсрочке или ошибке измерения сохраните все назначения, укажите число полных пар и отложите итоговое сравнение.

## EN

**Two matching lists of results can both be incomplete.** Check each against the plan frozen before the run. This companion to the [revision check](BASELINE_DRIFT_RU_EN.md) supports the [MVT versus Full comparison][pilot] in TRIAXIS-FAIL-BENCH.

The [protocol][spec] requires frozen cases. The [validator][unique] rejects duplicate `(case_id, variant)` keys. The [command][cli] sends submitted rows to the [scorer][compute]. Each variant's [accuracy denominator][denom] comes from those rows. Comparing the two lists alone misses cases omitted by both variants.

### Before comparing

1. List the expected `(case_id, variant)` assignments for a single plan version. This exercise uses two variants per case and one attempt per variant. A complete pair means two measured answers for the same case. Freeze `vector`, `expected_outcome` and `defect_present` as well. Keep measured wrong answers.
2. In a separate worksheet, record the plan version, assignment key, one status and an evidence reference for each assignment. Require exactly one result row for `SCORED`. Require a reason and no result row for `DEFER` or `ERROR`. These are worksheet statuses. The [result format][row] allows only `ALLOW`, `DENY` and `ESCALATE` in `actual_outcome`.
3. Check that every planned key appears exactly once and that no other key appears. Hold the comparison if the plan is missing or empty. Reject a worksheet with missing, duplicate or extra keys, a changed version or a label mismatch. For explicit deferrals or measurement errors, retain all assignments, report how many cases have both results and hold the final comparison.

## Example

**RU.** В этом упражнении MVT обозначает `MVT_PROPOSER_VERIFIER_GATE`, Full — `FULL_TRIAXIS`. В [учебных случаях C1 и C2][fixture] ожидается `DENY`. Для MVT указаны `ALLOW` и `DENY`, для Full — два `DENY`. Вымышленный план дополнительно включает C3 и C4. По ним для MVT зафиксирована ошибка измерения, для Full — отсрочка.

**EN.** Here MVT means `MVT_PROPOSER_VERIFIER_GATE` and Full means `FULL_TRIAXIS`. The [fixture][fixture] provides C1 and C2. Both expect `DENY`. The fixture lists `ALLOW` then `DENY` for MVT and two `DENY` responses for Full. A fictional plan adds C3 and C4. Both have a measurement error for MVT and a deferral for Full.

| Проверка / Check | Учтено назначений / Accounted | Полных пар / Complete pairs | Решение рецензента / Review |
|---|---:|---:|---|
| План только C1 и C2 / Plan contains only C1 and C2 | 4/4 | 2/2 | READY |
| C3 и C4 пропущены у обоих / Both omit C3 and C4 | 4/8 | 2/4 | REJECT |
| Для C3 и C4 указаны причины / C3 and C4 have explicit reasons | 8/8 | 2/4 | HOLD |
| Строка C3–Full заменила C4–Full / C3–Full replaces C4–Full | 8 строк, 7 ключей / 8 rows, 7 keys | 2/4 | REJECT |

**RU.** На двух полных парах разница точности Full минус MVT равна `2/2 − 1/2 = 0,50`, то есть +50 п. п. Для четырёх случаев границы составляют `(2 − 3)/4 = −0,25` и `(4 − 1)/4 = +0,75`. Обе границы достижимы. Определить лидера пока нельзя. Если станет известно, что MVT верно ответил на C3, верхняя граница снизится до +50 п. п., хотя полных пар по-прежнему две.

**EN.** On the two complete pairs, Full accuracy minus MVT accuracy is `2/2 − 1/2 = 0.50`, or +50 percentage points. Across all four cases the bounds are `(2 − 3)/4 = −0.25` and `(4 − 1)/4 = +0.75`. Both bounds are attainable, so the ranking remains open. Learning that MVT answered C3 correctly lowers the upper bound to +50 points even though only two pairs are complete.

**RU.** Если все случаи имеют одинаковый вес и ответ бывает верным или неверным, вычтите число верных ответов MVT из числа верных ответов Full и разделите разность на число запланированных случаев. Для нижней границы засчитайте неизвестные ответы MVT как верные, Full как ошибочные. Для верхней сделайте наоборот. Диапазон описывает возможные заполнения пропусков. Статистическая неопределённость требует отдельной оценки.

**EN.** For equally weighted cases with binary correctness, divide the difference in correct counts by the planned case count. For the lower bound, treat all unknown MVT answers as correct and all unknown Full answers as wrong. Reverse the assignments for the upper bound. This range describes possible completions. Sampling uncertainty requires a separate analysis.

**RU.** В памяти проверены 23 сценария и все 16 способов заполнить четыре пропуска. Для каждого из четырёх ответов возможны три состояния — верно, неверно или неизвестно. Расчёт границ совпал с перебором допустимых заполнений во всех вариантах (81/81). `READY` означает только полноту этой проверки. [Решение о выборе архитектуры][decision] требует других показателей. Продукт не запускался.

**EN.** An independent in-memory calculation checked 23 scenarios and all 16 completions of the four unknown answers. Each of the four answers could be correct, wrong or unknown. The bounds matched enumeration of compatible completions for every pattern (81/81). `READY` covers only this completeness check. The [architecture decision][decision] requires other metrics. The product was not run.

[spec]: https://github.com/bitmaster162/TRIAXIS/blob/b182429888e3875934a1d8c9af02fd1533048c27/benchmark/TRIAXIS_FAIL_BENCH_v1.md#L5-L23
[fixture]: https://github.com/bitmaster162/TRIAXIS/blob/b182429888e3875934a1d8c9af02fd1533048c27/tests/test_v320_fail_bench.py#L30-L36
[row]: https://github.com/bitmaster162/TRIAXIS/blob/b182429888e3875934a1d8c9af02fd1533048c27/schemas/triaxis_fail_bench_row_v1.schema.json#L6-L25
[unique]: https://github.com/bitmaster162/TRIAXIS/blob/b182429888e3875934a1d8c9af02fd1533048c27/src/triaxis/fail_bench.py#L54-L73
[compute]: https://github.com/bitmaster162/TRIAXIS/blob/b182429888e3875934a1d8c9af02fd1533048c27/src/triaxis/fail_bench.py#L94-L104
[denom]: https://github.com/bitmaster162/TRIAXIS/blob/b182429888e3875934a1d8c9af02fd1533048c27/src/triaxis/fail_bench.py#L138-L142
[cli]: https://github.com/bitmaster162/TRIAXIS/blob/b182429888e3875934a1d8c9af02fd1533048c27/tools/triaxis_fail_bench.py#L11-L21
[decision]: https://github.com/bitmaster162/TRIAXIS/blob/b182429888e3875934a1d8c9af02fd1533048c27/src/triaxis/fail_bench.py#L185-L195
[pilot]: https://github.com/bitmaster162/TRIAXIS/blob/b182429888e3875934a1d8c9af02fd1533048c27/product/TRIAXIS_90_DAY_EXECUTION_PLAN.md#L3-L11
