//go:build e2e

package e2e

import "testing"

func TestUIOutdatedNetworksFormIsRefused(t *testing.T) {
	_, page, _ := uiPortalWithKeys(t, "one")
	const trusted, home, office = "input[name=trusted]", "192.168.69.211", "10.9.0.1"
	const saveButton = "Save networks"
	openManage(t, page.GetByTestId("key"))
	must(t, page.GetByText("Edit networks").Click())
	must(t, page.Locator(trusted).Fill(home))
	must(t, clickButton(page, saveButton))
	shown := page.GetByTestId("key-networks")
	must(t, expect.Locator(shown).ToContainText(home))

	other, err := page.Context().NewPage()
	must(t, err)
	gotoPath(t, other, "/")
	openManage(t, other.GetByTestId("key"))
	must(t, other.GetByText("Edit networks").Click())
	must(t, other.Locator(trusted).Fill(""))
	must(t, clickButton(other, saveButton))
	must(t, expect.Locator(other.GetByTestId("key-networks")).ToHaveCount(0))

	openManage(t, page.GetByTestId("key"))
	must(t, page.GetByText("Edit networks").Click())
	must(t, page.Locator(trusted).Fill(home+", "+office))
	must(t, clickButton(page, saveButton))
	alert := page.GetByText("The networks of this key changed after this page was opened")
	must(t, expect.Locator(alert).ToBeFocused())
	must(t, expect.Locator(page.GetByTestId("current-networks")).ToContainText("pre-authorized from no network"))
	must(t, expect.Locator(shown).ToHaveCount(0))
	must(t, expect.Locator(page.Locator(trusted)).ToHaveValue(home+", "+office))

	must(t, page.Locator(trusted).Fill(office))
	must(t, clickButton(page, saveButton))
	must(t, expect.Locator(shown).ToHaveText("pre-authorized from "+office+"/32"))
}
