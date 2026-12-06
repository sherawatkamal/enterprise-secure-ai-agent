# Limitations

- **Symmetric keys.** Both token types are HS256, with keys from `.env`. There is no key rotation or revocation. A stolen delegation token is valid for up to 60 seconds; a stolen user token for up to 15 minutes.
- **No rate limiting** on login or chat.
- **One model.** Real-model traces use Llama 3.1 8B. It never attempted a forbidden tool, because none was offered, so the host refusal path is shown with a scripted model. Other models may behave differently.
- **The agent sometimes declines instead of searching.** For the carrier question, no role called `search_documents` and all said they could not access the information.
- **Small synthetic dataset.** 4 employees, 7 documents, 4 tickets and 5 financial records.
- **Audit log.** Append-only for the gateway through grants and RLS, but a database superuser can change it. There is no tamper-evident chain.
- **Answer cache** is per process and in memory. A shared cache would need the same user and role key.
- **Databricks** integration is described, not implemented or tested.
