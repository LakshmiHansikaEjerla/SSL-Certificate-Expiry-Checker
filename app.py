
import streamlit as st
import ssl
import socket
from datetime import datetime, timezone

st.set_page_config(
    page_title="SSL Certificate Expiry Checker",
    page_icon="🔒"
)

st.title("🔒 SSL Certificate Expiry Checker")
st.write("Check when an SSL certificate expires.")

domain = st.text_input(
    "Enter website domain",
    placeholder="example.com"
)

if st.button("Check Certificate"):
    if not domain.strip():
        st.warning("Please enter a domain name.")
    else:
        try:
            host = domain.strip().replace("https://", "").replace("http://", "").split("/")[0]

            context = ssl.create_default_context()

            with socket.create_connection((host, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=host) as secure_sock:
                    certificate = secure_sock.getpeercert()

            expiry = datetime.strptime(
                certificate["notAfter"],
                "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)

            remaining = expiry - datetime.now(timezone.utc)

            st.success("Certificate retrieved successfully!")
            st.write("**Domain:**", host)
            st.write("**Expiry date (UTC):**", expiry.strftime("%d %B %Y, %H:%M:%S"))
            st.write("**Days remaining:**", remaining.days)

            if remaining.total_seconds() < 0:
                st.error("Certificate has expired!")
            elif remaining.days <= 30:
                st.warning("Certificate is expiring soon!")
            else:
                st.success("Certificate is valid.")

        except Exception as e:
            st.error(f"Unable to check certificate: {e}")
