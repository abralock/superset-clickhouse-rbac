# Who sees what in DefectDojo: set it up in the web pages

Example used on this page: the product suite `shipping` with the repos `shipping:tracking-api` and
`shipping:label-printer`, a second suite `warehouse`, and two people, Alex and Sam. Both work on `shipping`; they must
see its findings and be able to mark them false positive, and see nothing else.

| | DefectDojo 3.6 (open source) | DefectDojo 2.40 |
|---|---|---|
| Groups of people | none in the pages: add people to the suite itself, or use Keycloak groups | yes, **Groups** |
| Roles | none: whoever sees a suite can also edit its findings | Reader (view), Writer (can mark false positive), and more |
| Name of a suite | **Organization** (Product Type in the API) | **Product Type** |
| Name of a repo | **Asset** (Product in the API) | **Product** |

Do these steps as an administrator. Superset has its own access: see [MANUAL_SETUP.md](MANUAL_SETUP.md).

## DefectDojo 3.6

**1. Create the suite.** *Assets → Add Organization*. The name must equal the `product_suite` in
`security.product_suites` exactly, or the dashboard shows its findings to administrators and leadership only.

![Add Organization](images/defectdojo-access/36-01-add-suite.png)

The repos (Assets) are created by the pipeline's first import (AGENTS.md §5 "DefectDojo sync"), or with
*Assets → Add Asset*.

**2. Create the person.** *Users → Users*, then *New User* in the menu of the list. Leave **Staff status** and
**Superuser status** empty: staff see and edit everything. (People who sign in with Keycloak get their account at the
first sign-in; skip this step.)

![Add User](images/defectdojo-access/36-03-add-user.png)

A new person sees nothing yet:

![Alex sees no Organizations](images/defectdojo-access/36-04-alex-before.png)

**3. Add people to the suite.** Open the Organization. In the box **Authorized Users**, open the menu and choose
*Add Users*.

![Authorized Users, Add Users](images/defectdojo-access/36-05-suite-add-users-menu.png)

Select one or more people (Ctrl or Cmd for several) and submit.

![Select the users](images/defectdojo-access/36-06-pick-users.png)

![The suite with its authorized users](images/defectdojo-access/36-07-suite-members.png)

To take access away, use the menu in front of the person in this list, *Remove*.

**One person, several suites.** Open the person's page (*Users → Users*). In the box **Organizations this User can
access**, open the menu and choose *Add Organizations*. Here Sam also gets `warehouse`:

![Add Organizations to a user](images/defectdojo-access/36-08-user-several-suites.png)

![Sam can access shipping and warehouse](images/defectdojo-access/36-09-user-page.png)

**One repo only.** Do not add the person to the Organization. Open the Asset and add them to **its** Authorized Users.

**Many people: Keycloak groups.** With Keycloak sign-in, the file `groups.yaml` connects a Keycloak group to suites, and
nobody has to be added by hand (AGENTS.md §5 "Keycloak sign-in for DefectDojo"):

```yaml
groups:
  team-shipping: [shipping]
```

### Check it

Sign in as Alex. Only `shipping` is there:

![Alex sees only shipping](images/defectdojo-access/36-10-alex-suites.png)

Alex can mark a finding false positive (finding menu, *Close Finding*, tick *False Positive*):

![Finding marked false positive by Alex](images/defectdojo-access/36-12-alex-false-positive.png)

The address of a `warehouse` finding is refused:

![Alex is refused](images/defectdojo-access/36-13-alex-refused.png)

## DefectDojo 2.40

Create the Product Type and the people as above (*Products → Add Product Type*, *Users → Users → New User*). Then:

**1. Create a group.** *Users → Groups*, then *New Group*. Leave **Global role** empty: a global role applies to every
suite.

![Add Group](images/defectdojo-access/240-05-add-group.png)

**2. Add the people.** On the group's page, box **Members of this Group**, menu *Add Users*. The **Group role** says who may manage the
group itself, not what they see: *Reader* is right for members.

![Add Group Members](images/defectdojo-access/240-06-add-members.png)

**3. Give the group its suite.** On the group's page, box **Product Types this Group can access**, menu *Add Product
Types*. This **Role** decides
what the members can do in the suite: *Writer* to mark false positives, *Reader* to view only.

![Add the Product Type with the role Writer](images/defectdojo-access/240-07-add-suite-role.png)

The result: two people, one suite, Writer. (DefectDojo adds whoever created the group as its Owner.) From now on, a new
colleague only needs step 2.

![The group page](images/defectdojo-access/240-08-group-page.png)

### Check it

Alex sees only `shipping`, and a `warehouse` finding is refused:

![Alex sees only shipping](images/defectdojo-access/240-10-alex-suites.png)

![Alex is refused](images/defectdojo-access/240-13-alex-refused.png)

(Screenshots of the test setup with DefectDojo 3.6.201 and 2.40.3, invented people and findings. Alex marking a finding
false positive was tested on both versions.)
