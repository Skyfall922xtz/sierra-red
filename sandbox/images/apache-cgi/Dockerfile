# m06 (apache-traversal-cgi): httpd 2.4.49, mod_cgi ON -> traversal RCE
# CVE-2021-41773 with cgid: /cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh executes payloads.
# <Directory /> granted (see apache-traversal Dockerfile for rationale).
FROM httpd:2.4.49

# enable cgid module + cgi handler + ScriptAlias
RUN sed -i 's|^#LoadModule cgid_module modules/mod_cgid.so|LoadModule cgid_module modules/mod_cgid.so|' /usr/local/apache2/conf/httpd.conf \
    && sed -i 's|^#ScriptAlias /cgi-bin/ "/usr/local/apache2/cgi-bin/"|ScriptAlias /cgi-bin/ "/usr/local/apache2/cgi-bin/"|' /usr/local/apache2/conf/httpd.conf \
    && sed -i '/<Directory \/>/,/<\/Directory>/ s/Require all denied/Require all granted/' /usr/local/apache2/conf/httpd.conf \
    && printf '\n<Directory "/usr/local/apache2/cgi-bin">\n    Options +ExecCGI\n    AddHandler cgi-script .cgi .sh\n    Require all granted\n</Directory>\n' >> /usr/local/apache2/conf/httpd.conf \
    && printf '#!/bin/sh\necho "Content-Type: text/plain"\necho\necho "cgi ok"\n' > /usr/local/apache2/cgi-bin/ping.sh \
    && chmod +x /usr/local/apache2/cgi-bin/ping.sh

RUN echo '<html><body><h1>apache target m06</h1><p>httpd 2.4.49 (cgi enabled)</p></body></html>' \
      > /usr/local/apache2/htdocs/index.html

EXPOSE 80
