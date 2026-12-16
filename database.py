import mysql.connector
import streamlit as st


def get_connection():
    """Credentials sirf st.secrets se aate hain, code mein kuch hard-coded nahi."""
    c = st.secrets["mysql"]
    params = dict(
        host=c["host"],
        port=int(c.get("port", 4000)),
        user=c["user"],
        password=c["password"],
        database=c["database"],
        connection_timeout=10,
    )
    if c.get("ssl_ca"):  # optional: AWS RDS CA bundle path
        params["ssl_ca"] = c["ssl_ca"]
    return mysql.connector.connect(**params)
