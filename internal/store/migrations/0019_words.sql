-- The descriptions of two built-in roles, in the words of the interface: what connects is an app, and the settings are not changed there.
UPDATE policy.roles SET description = 'Everything, including people, roles, apps and keys.' WHERE built_in AND name = 'administrator';
UPDATE policy.roles SET description = 'Connects and asks who it is (the tool whoami). The least that an app needs.' WHERE built_in AND name = 'connect';
