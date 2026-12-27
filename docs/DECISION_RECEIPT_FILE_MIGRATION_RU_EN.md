# Файл перенесён. Заказ выполнен? / File copied. Order fulfilled?

[Русский](#ru) · [English](#en) · [TRIAXIS Research Assurance MVP PRD, § MVP](https://github.com/bitmaster162/TRIAXIS/blob/b182429888e3875934a1d8c9af02fd1533048c27/product/TRIAXIS_RESEARCH_ASSURANCE_MVP_PRD.md#L7-L19)

## RU

**Синтетический учебный пример.** Заказ, оба отчёта и все числа вымышлены. Здесь нет результатов испытаний TRIAXIS. Ссылка на PRD задаёт структуру разбора.

Театру теней нужен один PDF с тремя силуэтами. В заказе указаны **лиса, сова и заяц**, каждый ровно один раз. При переносе в папку театра файл должен остаться побайтово неизменным. Театр закрывает заказ только при выполнении обоих условий.

### 1. Реестр утверждений

- Файл в папке театра совпадает с исходным файлом редакции «Янтарь».
- Театр получил все заказанные силуэты.

### 2. Реестр источников

| Отчёт | Что зафиксировано в примере |
| --- | --- |
| Перенос | Исходник и копия редакции «Янтарь» в папке театра совпали побайтово. После сравнения панель показала «Заказ выполнен на 100%». |
| Просмотр | Проверяющий открыл эту же копию и записал силуэты в порядке страниц — лиса, сова, сова. |

### 3. Матрица согласий и противоречий

| Утверждение | Перенос | Просмотр |
| --- | --- | --- |
| Копия точна | Подтверждает | Сравнения с исходником нет |
| Заказ выполнен | Панель заявляет о выполнении | Опровергает. Заяц отсутствует |

### 4. Неподтверждённое число

Панель показывает «100%», хотя на трёх страницах есть только два из трёх нужных силуэтов. Условия заказа не предусматривают частичной приёмки.

### 5. Связь свидетельств

Сравнение байтов → статус переноса → надпись на панели. Статус и надпись опираются на одно наблюдение. Просмотр той же копии отдельно проверяет её содержимое.

### 6. Решающие условия и опровержения

Для приёмки переноса нужны верная папка, редакция и совпадение байтов. Чтобы закрыть заказ, нужно также проверить каждый силуэт и число его появлений. Место зайца заняла вторая сова.

### 7. Контрольные примеры

Каждая строка описывает отдельный вариант. Считайте, что перенос выполнен верно, если не указано иное.

| Предлагаемая проверка | Ожидаемое решение |
| --- | --- |
| Точная копия с двумя совами | Принять перенос. Заказ оставить открытым. |
| Все силуэты на месте, но копия отличается от исходника на байт | Отклонить перенос. Заказ не закрывать. |
| Проверяющий видел полный набор в другой редакции | Полнота целевой редакции по этому отчёту неизвестна. |
| Точная копия в нужной папке с одной лисой, одной совой и одним зайцем | Принять перенос и закрыть заказ для проверенной редакции. |

### 8. Таблица решений

| Решение | К чему относится |
| --- | --- |
| `ADOPT` | Принять перенос редакции «Янтарь». |
| `REJECT` | Отклонить вывод панели о выполнении заказа. |
| `EXPERIMENT` | Для исправленной редакции повторить сравнение байтов и просмотр страниц. |
| `UNKNOWN` | Поступила ли исправленная редакция в папку театра. |

### 9. Decision Assurance Receipt

**«Янтарь» · перенос принят · заказ открыт.** В комплекте отсутствует заяц.

| Утверждение | Источник | Критерий приёмки |
| --- | --- | --- |
| Все силуэты доставлены | «Просмотр» целевой копии | В файле ровно одна лиса, одна сова и один заяц. |

Для пересмотра проверяющему нужны оба отчёта об одной исправленной копии. В другом заказе замените перечень, укажите редакцию и сохраните два отдельных решения.

## EN

**Synthetic teaching example.** The order, both reports and all figures are fictional. No TRIAXIS performance was measured. The linked PRD supplies the review format.

A shadow theatre orders one PDF containing three silhouettes. The order requires **a fox, an owl and a hare**, each exactly once. Migration to the theatre’s folder must preserve every byte. The theatre closes the order only when both conditions hold.

### 1. Claim register

- The file in the theatre’s folder matches the source file for the Amber edition.
- The theatre received every requested silhouette.

### 2. Source register

| Report | Observation in the example |
| --- | --- |
| Transfer | The source and the Amber copy in the destination folder matched byte for byte. That event triggered a dashboard label reading “Order 100% fulfilled.” |
| Inspection | A reviewer opened that same copy and recorded the silhouettes in page order — fox, owl, owl. |

### 3. Agreement and contradiction matrix

| Claim | Transfer | Inspection |
| --- | --- | --- |
| The copy is exact | Confirms a byte match | No comparison with the source |
| The order is complete | Dashboard claims completion | Contradicts. The hare is missing. |

### 4. Unsupported number

“100% fulfilled” lacks support. Three pages show two distinct requested silhouettes. The order defines no partial credit.

### 5. Evidence correlation map

Byte comparison → transfer status → dashboard label. The status and the label share one observation. Inspection of the same copy addresses a separate question about its contents.

### 6. Load-bearing claims and defeaters

Accepting migration requires the right folder, the right edition and matching bytes. Closing the order also requires checking each silhouette and how often it appears. A second owl took the hare’s place.

### 7. Falsification experiments

Each row describes a separate scenario. Assume all migration conditions hold unless stated otherwise.

| Proposed check | Expected decision |
| --- | --- |
| Exact copy with two owls | Accept migration. Keep the order open. |
| All silhouettes present, but one byte differs from the source | Reject migration. Keep the order open. |
| The reviewer saw a complete set in a different edition | That report leaves the destination edition’s completeness unknown. |
| Exact copy in the right folder with one fox, one owl and one hare | Accept migration and close the order for the reviewed edition. |

### 8. Decision table

| Decision | Scope |
| --- | --- |
| `ADOPT` | Accept the migration of Amber. |
| `REJECT` | Reject the dashboard’s conclusion that the order is complete. |
| `EXPERIMENT` | Repeat the byte comparison and page inspection for a corrected edition. |
| `UNKNOWN` | Whether a corrected edition has reached the theatre’s folder. |

### 9. Decision Assurance Receipt

**Amber · migration accepted · order open.** The hare is missing.

| Claim | Source | Acceptance criterion |
| --- | --- | --- |
| Every silhouette was delivered | Inspection of the destination copy | The fox, owl and hare must each appear exactly once. |

To reconsider, the reviewer needs both reports for the same corrected copy. For another order, substitute the required items, name the edition and record both decisions separately.
