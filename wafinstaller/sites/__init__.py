"""Managed sites: a Site model edited with forms, turned into web server config.

validators.py checks every value, renderer.py turns a Site into config text,
service.py writes it safely (test, reload, restore on failure), forms.py and
views.py are the panel pages.
"""
