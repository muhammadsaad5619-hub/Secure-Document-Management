# References

## Libraries and tools

| Name | Version | Used for |
|---|---|---|
| Python | 3.11 | Implementation language |
| Flask | 3.1.3 | Web framework |
| Flask-Login | 0.6.3 | Login state and session protection |
| Flask-WTF | 1.3.0 | CSRF protection |
| Flask-SQLAlchemy / SQLAlchemy | 3.1.1 / 2.0.44 | Object-relational mapper, parameterised queries |
| Flask-Limiter | 4.1.1 | Rate limiting |
| cryptography (pyca) | 50.0.2 | AES-256-GCM, X25519, Ed25519, HKDF-SHA256 |
| argon2-cffi | 25.1.0 | Argon2id password hashing and key derivation |
| PyOTP | 2.12.0 | Time-based one-time passwords |
| qrcode | 8.2 | QR code for authenticator enrolment |
| itsdangerous | 2.2.0 | Signed, expiring share-link tokens |
| python-dotenv | 1.2.4 | Loading secrets from `.env` |
| pytest | 9.2.0 | Automated tests |
| python-docx | 1.2.0 | Building this report |
| Bootstrap | 5.3.3 | User-interface styles |
| SQLite | bundled with Python | Database |
| Burp Suite Community Edition | current | Manual identifier-manipulation test |

## Standards and guidance

1. OWASP Foundation. *Password Storage Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
2. OWASP Foundation. *Authentication Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
3. OWASP Foundation. *Session Management Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
4. OWASP Foundation. *Authorization Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
5. OWASP Foundation. *Insecure Direct Object Reference Prevention Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
6. OWASP Foundation. *Cross-Site Request Forgery Prevention Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
7. OWASP Foundation. *Cryptographic Storage Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
8. OWASP Foundation. *Logging Cheat Sheet.* https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
9. OWASP Foundation. *OWASP Top 10: 2021*, A01 Broken Access Control and A02 Cryptographic Failures. https://owasp.org/Top10/
10. Dworkin, M. *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC.* NIST Special Publication 800-38D, 2007.
11. Barker, E. *Recommendation for Key Management: Part 1, General.* NIST Special Publication 800-57 Part 1, Revision 5, 2020.
12. Grassi, P. et al. *Digital Identity Guidelines: Authentication and Lifecycle Management.* NIST Special Publication 800-63B, 2017.
13. Biryukov, A., Dinu, D., Khovratovich, D., Josefsson, S. *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications.* RFC 9106, 2021.
14. Langley, A., Hamburg, M., Turner, S. *Elliptic Curves for Security.* RFC 7748, 2016 (X25519).
15. Josefsson, S., Liusvaara, I. *Edwards-Curve Digital Signature Algorithm (EdDSA).* RFC 8032, 2017 (Ed25519).
16. Krawczyk, H., Eronen, P. *HMAC-based Extract-and-Expand Key Derivation Function (HKDF).* RFC 5869, 2010.
17. Krawczyk, H., Bellare, M., Canetti, R. *HMAC: Keyed-Hashing for Message Authentication.* RFC 2104, 1997.
18. M'Raihi, D. et al. *TOTP: Time-Based One-Time Password Algorithm.* RFC 6238, 2011.
19. Shostack, A. *Threat Modeling: Designing for Security.* Wiley, 2014 (STRIDE).
20. Saltzer, J., Schroeder, M. "The Protection of Information in Computer Systems." *Proceedings of the IEEE*, 63(9), 1975 (least privilege, complete mediation, fail-safe defaults).

## Library documentation

21. Python Cryptographic Authority. *cryptography documentation.* https://cryptography.io/
22. Schlawack, H. *argon2-cffi documentation.* https://argon2-cffi.readthedocs.io/
23. Pallets. *Flask documentation*, including "Security Considerations". https://flask.palletsprojects.com/
24. Pallets. *ItsDangerous documentation.* https://itsdangerous.palletsprojects.com/
25. SQLAlchemy authors. *SQLAlchemy 2.0 documentation.* https://docs.sqlalchemy.org/
26. PortSwigger. *Burp Suite documentation.* https://portswigger.net/burp/documentation

## Use of AI assistance

An AI coding assistant (Claude, by Anthropic, used through Claude Code) was
used to help write the source code, the automated tests, the attack demo
scripts and the first draft of this documentation, working from the team's
project plan and architecture. The team reviewed the generated material, ran
the tests and demos, and is responsible for the final content. No
cryptographic primitive was written by the team or by the assistant; all
cryptography is provided by the libraries listed above.
