# Limitations

- **Symmetric keys.** Both token types are HS256, with keys from `.env`. There is no key rotation. A stolen user token works for up to 15 minutes unless the account is deactivated or its role changes, which the API checks on every request. A delegation token works for one call of one tool within 60 seconds.
- **A compromised tool server** holds a login that can switch to any application role. Row-level security still requires an active account whose role matches, but the server could act as any real user. Its database login is the most sensitive credential in the system.
- **Rate limiting** covers failed logins per username only, in one process. Chat is not rate-limited.
- **One model.** Real-model traces use Llama 3.1 8B. It never attempted a forbidden tool, because none was offered, so the host refusal path is shown with a scripted model. Other models may behave differently.
- **The agent sometimes declines instead of searching.** For the carrier question, no role called `search_documents` and all said they could not access the information.
- **Small synthetic dataset.** 4 employees, 7 documents, 4 tickets and 5 financial records.
- **Audit log.** Written only through `record_audit`, but a database superuser can change it, and there is no tamper-evident chain.
- **Answer cache** is per process and in memory. A shared cache would need the same user and role key.
- **Databricks** integration is described, not implemented or tested.
