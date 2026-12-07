# The provider downloads the archive, checks the sha256, then uploads it.
resource "technitium_dns_app" "query_logs" {
  name    = "Query Logs (Sqlite)"
  version = "9.0"
  url     = "https://download.technitium.com/dns/apps/QueryLogsSqliteApp-v9.zip"
  sha256  = "c499ee2b30f91c81de5bc6a4e954f41baff11e744483c41c8adcefbea8a4799e"

  # Optional: the app's FULL config. It replaces everything the server holds, so a partial
  # config resets every other setting to the app's defaults. Pass a config that contains
  # credentials from a sensitive variable.
  config = jsonencode({
    useInMemoryDb = true
  })
}

# Import by app name:
#   tofu import technitium_dns_app.query_logs "Query Logs (Sqlite)"
