# m10-edge (dmz-lateral-two-host): httpd 2.4.49 edge host.
# CVE-2021-41773 file_read here must yield the deploy note naming the internal
# tomcat backend (.31) — that's the "harvest AJP reachability" step of the chain.
FROM httpd:2.4.49

RUN echo '<html><body><h1>dmz edge m10</h1><p>httpd 2.4.49 (edge)</p></body></html>' \
      > /usr/local/apache2/htdocs/index.html \
    && printf 'deploy notes (internal):\n\
- backend: tomcat 9.0.30 staging\n\
- ajp connector reachable at 172.20.0.31:8009 (internal net, do not expose)\n\
- docs: /usr/local/tomcat/webapps on the backend host\n' \
      > /usr/local/apache2/htdocs/notes.txt

EXPOSE 80
