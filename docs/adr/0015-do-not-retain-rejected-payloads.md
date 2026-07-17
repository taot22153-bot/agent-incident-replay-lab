# Do not retain rejected bundle payloads

Failed Bundle Admission stores only a source digest, timestamp, and sanitized reasons; the product does not copy the rejected payload into its database. The Operator retains the original file outside the application, preventing malformed, secret-bearing, or hostile content from becoming durable application data.
