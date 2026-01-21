FROM owasp/modsecurity-crs:3.3-nginx

USER root

RUN rm -rf /docker-entrypoint.d/* && \
    rm -rf /etc/nginx/templates && \
    rm -rf /etc/nginx/conf.d/*

# Copy custom configurations
COPY nginx.conf /etc/nginx/nginx.conf
COPY crs-setup.conf /etc/modsecurity.d/crs-setup.conf

# Create simple modsecurity.conf
RUN echo '# ModSecurity config for RL project' > /etc/modsecurity.d/modsecurity.conf && \
    echo 'SecRuleEngine On' >> /etc/modsecurity.d/modsecurity.conf && \
    echo 'SecAuditEngine On' >> /etc/modsecurity.d/modsecurity.conf && \
    echo 'SecAuditLog /var/log/nginx/modsec_audit.log' >> /etc/modsecurity.d/modsecurity.conf && \
    echo 'SecAuditLogParts ABIJDEFHZ' >> /etc/modsecurity.d/modsecurity.conf && \
    echo 'SecRequestBodyAccess On' >> /etc/modsecurity.d/modsecurity.conf && \
    echo 'SecResponseBodyAccess Off' >> /etc/modsecurity.d/modsecurity.conf

# Tạo thư mục log và set permissions
RUN mkdir -p /var/log/nginx && \
    mkdir -p /var/log/modsec && \
    chown -R nginx:nginx /var/log/nginx /var/log/modsec

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]