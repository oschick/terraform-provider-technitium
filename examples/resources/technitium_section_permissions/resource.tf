# Everyone may view the logs; no other group besides the forced ones has access.
# Administrators always keep full access and cannot be listed here.
resource "technitium_section_permissions" "logs" {
  section = "Logs"
  group_permissions = {
    Everyone = {
      can_view   = true
      can_modify = false
      can_delete = false
    }
  }
}
