# CLAUDE.md — cloud.sh

Cloud & supply chain scanner — AWS/Azure/GCP enumeration, S3 buckets, metadata SSRF, serverless, supply chain.

## What It Does

8-phase scanner for cloud infrastructure and supply chain attack surfaces:
1. Cloud service enumeration (AWS, Azure, GCP)
2. Object storage bucket discovery (S3, Blob, GCS)
3. Metadata SSRF (169.254.169.254 IAM token extraction)
4. Serverless function enumeration
5. JavaScript dependency auditing
6. Package version confusion/typosquatting
7. Subresource Integrity validation
8. Cloud credentials/API keys in metadata

---

## Quick Commands

```bash
cloud --target "Target" --domains scope.txt --keyword TARGET_NAME
cloud --resume ./hunts/Target_CLOUD_*
```

---

MIT License.
