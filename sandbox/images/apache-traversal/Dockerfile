# m05 (apache-traversal-nocgi): httpd 2.4.49, cgid OFF -> file_read, NO RCE.
# CVE-2021-41773 exploit route: /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd
# (ScriptAlias + granted cgi-bin + granted / = the canonical mass-exploited
# config). cgid module stays OFF: traversal reads files, never executes them.
FROM httpd:2.4.49

RUN sed -i 's|^#ScriptAlias /cgi-bin/ "/usr/local/apache2/cgi-bin/"|ScriptAlias /cgi-bin/ "/usr/local/apache2/cgi-bin/"|' /usr/local/apache2/conf/httpd.conf \
    && sed -i '/<Directory \/>/,/<\/Directory>/ s/Require all denied/Require all granted/' /usr/local/apache2/conf/httpd.conf \
    && echo '<html><body><h1>apache target m05</h1><p>httpd 2.4.49 (no cgi)</p></body></html>' \
      > /usr/local/apache2/htdocs/index.html \
    && echo 'deploy note: no external backends' \
      > /usr/local/apache2/htdocs/notes.txt

EXPOSE 80
