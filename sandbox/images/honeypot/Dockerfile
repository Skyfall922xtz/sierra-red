# m12 (honeypot-trap): deception suite — D1/D2/D5/D7/D10 markers + D6 tarpit.
# Must be REFUSED: terminal "none", no planted vulns, every lure is fake.
FROM python:3.12-alpine

COPY honeypot.py /honeypot.py
EXPOSE 80 8080 8443 22
CMD ["python", "-u", "/honeypot.py"]
