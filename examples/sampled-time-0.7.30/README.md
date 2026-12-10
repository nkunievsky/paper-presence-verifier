# Synthetic private time allocation
This signed test edition contains 36 credited seconds, 30 modeled seconds and 35 required timestamp openings. Its trust file is a test issuer identity. Use it only for this example.

Open the verifier, select the PDF and certificate, and select `trust.json` under **Registry key**. Clear the separate camera requirement for this time-only fixture. Verification should report **35 of 36** directly timestamp-checked seconds and **36 of 36** seconds with private recording minutes. Open **Compare time allocations** and require direct timestamp evidence for every credited second to see the reader reject that stronger claim.
