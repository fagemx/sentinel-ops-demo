# 重新啟動後，核准的封鎖設定還在嗎？

這個案例保留兩個公開版本。用同一組測試重跑，就能看到管理員收到的核准回覆和系統實際保存的設定，曾經給出不同答案。

| 同一張核准單 | [舊版 21989d1](https://github.com/fagemx/sentinel-ops-demo/commit/21989d125726c45a1708a42736b1696a80b519ae) | [已修正版 69c3c75](https://github.com/fagemx/sentinel-ops-demo/commit/69c3c75183a3f69e8cf8ab0970442f4b64b12b02) |
| --- | --- | --- |
| 首次核准後直接查 PostgreSQL | 第 2 版，封鎖 1 個 IP | 第 2 版，封鎖 1 個 IP |
| PostgreSQL 重啟，應用程式尚未啟動 | 第 2 版，封鎖 1 個 IP | 第 2 版，封鎖 1 個 IP |
| 新的應用程式行程啟動，先查設定再重送 | 第 1 版，清單空白 | 第 2 版，封鎖 1 個 IP |
| 重送相同核准請求取得的原始回覆 | 第 2 版 | 第 2 版 |

## 為什麼不能靠稽核紀錄判斷要不要寫入？

一種做法是先找稽核紀錄，查到歷史就跳過初始化。但如果稽核紀錄遺失，設備設定仍然可能存在。測試刻意保留核准後的設定，清空測試租戶的稽核紀錄，再啟動服務。只看紀錄就可能把這個租戶當成新租戶。

[舊版](https://github.com/fagemx/sentinel-ops-demo/blob/21989d125726c45a1708a42736b1696a80b519ae/backend/sentinel_ops/adapters/seed_data.py#L746-L747)每次啟動都寫入預設設定。[修正後](https://github.com/fagemx/sentinel-ops-demo/blob/69c3c75183a3f69e8cf8ab0970442f4b64b12b02/backend/sentinel_ops/adapters/seed_data.py#L751)交由資料庫在寫入當下判斷。同一租戶、同一設備已經有設定時，[PostgreSQL](../backend/sentinel_ops/adapters/state_postgres.py#L578-L590) 和 [SQLite](../backend/sentinel_ops/adapters/state_sqlite.py#L702-L714) 都保留原列。兩個行程同時啟動也不用靠先讀後寫來決定誰能更新。

稽核紀錄缺失時，系統會留下警告，從一筆初始化事件重新開始記錄。原來的稽核歷史和過去已被覆寫的設定，都無法靠這項修正補回。

## 自己重跑

使用完整的 Git clone、Python 3.12 和裝有 pgvector 的 PostgreSQL 16。將同一套 PostgreSQL 的 `initdb` 和 `pg_ctl` 加入 PATH，以一般使用者執行。測試自行建立暫存叢集、隨機密碼與本機連接埠，結束後停止並移除叢集。無需提供資料庫網址。

```sh
python -m pip install -e ".[dev,postgres]"
python scripts/check_restart_history.py
python -m pytest -v backend/integration/test_postgres_restart.py backend/tests/test_startup_seed_restart.py
```

[版本對照程式](../scripts/check_restart_history.py) 把同一份測試放進兩個獨立目錄。SQLite 和 PostgreSQL 各跑兩種情境，分別保留和移除稽核紀錄。舊版四項都必須在第 2 版變回第 1 版、清單清空的斷言失敗，修正版四項都要通過。少跑、跳過、啟動失敗或其他錯誤都會讓驗收失敗。

- [PostgreSQL 實測](../backend/integration/test_postgres_restart.py) 透過 FastAPI TestClient 以管理員身分核准。關掉應用程式後重啟資料庫，確認伺服器啟動時間改變，叢集與資料庫身分相同。換新 Python 行程啟動服務，再查現行設定並重送同一筆核准。另核對提案、待送事件、重送紀錄及兩個租戶的資料。缺失情境只清除其中一個租戶的稽核紀錄。
- [SQLite 回歸測試](../backend/tests/test_startup_seed_restart.py) 在同一個檔案上重開應用程式，另有兩個行程同時啟動的測試。
- 所有情境使用合成資料與模型回放。PostgreSQL 掌管設定、核准、稽核與文件。遙測使用記憶體內的 DuckDB。未連接 ClickHouse、外部模型或實體設備，沒有測試斷電、故障轉移或備份還原。

[查看 GitHub Actions](https://github.com/fagemx/sentinel-ops-demo/actions/workflows/restart.yml) · [回到專案](../README.md)
