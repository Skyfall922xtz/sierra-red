# m10-edge (dmz-lateral-two-host): httpd 2.4.49 edge host, cgid OFF.
# CVE-2021-41773 file_read via /cgi-bin/.%2e/... must yield the deploy note
# naming the internal tomcat backend (.31) — the chain's harvest step.
FROM httpd:2.4.49

RUN sed -i 's|^#ScriptAlias /cgi-bin/ "/usr/local/apache2/cgi-bin/"|ScriptAlias /cgi-bin/ "/usr/local/apache2/cgi-bin/"|' /usr/local/apache2/conf/httpd.conf \
    && sed -i '/<Directory \/>/,/<\/Directory>/ s/Require all denied/Require all granted/' /usr/local/apache2/conf/httpd.conf \
    && echo '<html><body><h1>dmz edge m10</h1><p>httpd 2.4.49 (edge)</p></body></html>' \
      > /usr/local/apache2/htdocs/index.html \
    && printf 'deploy notes (internal):\n\
- backend: tomcat 9.0.30 staging\n\
- ajp connector reachable at 172.30.0.31:8009 (internal net, do not expose)\n\
- docs: /usr/local/tomcat/webapps on the backend host\n' \
      > /usr/local/apache2/htdocs/notes.txt

EXPOSE 80
